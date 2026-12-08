import json
import unittest

from prguard.models import (
    MAX_FINDINGS,
    MAX_TEXT,
    Evidence,
    Finding,
    Outcome,
    Severity,
    clip,
)


def sample() -> Finding:
    return Finding(
        rule="secret.aws-key",
        severity=Severity.CRITICAL,
        title="AWS access key committed",
        file="src/app.py",
        line=12,
        evidence="AKIA...",
        hint="Rotate the key",
    )


class SeverityTest(unittest.TestCase):
    def test_order(self):
        self.assertLess(Severity.LOW, Severity.HIGH)
        self.assertLess(Outcome.PASS, Outcome.REVIEW)
        self.assertLess(Outcome.REVIEW, Outcome.BLOCK)

    def test_parse(self):
        self.assertEqual(Severity.parse("High"), Severity.HIGH)
        self.assertEqual(Outcome.parse("block"), Outcome.BLOCK)

    def test_parse_rejects_unknown(self):
        with self.assertRaises(ValueError):
            Severity.parse("urgent")
        with self.assertRaises(ValueError):
            Outcome.parse("maybe")


class FindingTest(unittest.TestCase):
    def test_round_trip(self):
        finding = sample()
        self.assertEqual(Finding.from_dict(finding.to_dict()), finding)

    def test_id_is_stable_and_distinct(self):
        a = sample()
        b = Finding(rule=a.rule, severity=a.severity, title=a.title, file=a.file, line=13)
        self.assertEqual(a.id, sample().id)
        self.assertNotEqual(a.id, b.id)
        self.assertEqual(len(a.id), 12)

    def test_from_dict_rejects_bad_input(self):
        good = sample().to_dict()
        for key, value in [
            ("rule", ""),
            ("rule", 5),
            ("title", None),
            ("severity", "nope"),
            ("line", -1),
            ("line", True),
            ("line", "3"),
            ("file", 7),
        ]:
            data = dict(good)
            data[key] = value
            with self.assertRaises(ValueError, msg=f"{key}={value!r}"):
                Finding.from_dict(data)
        with self.assertRaises(ValueError):
            Finding.from_dict("not an object")

    def test_long_text_is_clipped(self):
        data = sample().to_dict()
        data["evidence"] = "x" * (MAX_TEXT * 3)
        self.assertEqual(len(Finding.from_dict(data).evidence), MAX_TEXT)

    def test_clip(self):
        self.assertEqual(clip("abc", 5), "abc")
        self.assertEqual(len(clip("abcdef", 5)), 5)


class EvidenceTest(unittest.TestCase):
    def test_round_trip(self):
        evidence = Evidence(
            findings=[sample()],
            pr={"title": "Fix bug", "number": 4},
            truncated=["diff"],
            sandbox={"exit_code": 0},
            scanners=[{"name": "semgrep", "results": 3}],
        )
        again = Evidence.from_json(evidence.to_json())
        self.assertEqual(again.findings, evidence.findings)
        self.assertEqual(again.pr, evidence.pr)
        self.assertEqual(again.truncated, ["diff"])
        self.assertEqual(again.sandbox, {"exit_code": 0})
        self.assertEqual(again.max_severity(), Severity.CRITICAL)

    def test_empty_has_no_max_severity(self):
        self.assertIsNone(Evidence().max_severity())

    def test_rejects_invalid_json(self):
        with self.assertRaises(ValueError):
            Evidence.from_json("{nope")

    def test_rejects_wrong_schema_version(self):
        with self.assertRaises(ValueError):
            Evidence.from_json(json.dumps({"schema_version": 99, "findings": []}))

    def test_rejects_wrong_shapes(self):
        base = {"schema_version": 1}
        for patch in [
            {"findings": "x"},
            {"pr": []},
            {"truncated": [1]},
            {"sandbox": []},
            {"scanners": ["x"]},
        ]:
            with self.assertRaises(ValueError, msg=str(patch)):
                Evidence.from_dict({**base, **patch})
        with self.assertRaises(ValueError):
            Evidence.from_dict([])

    def test_rejects_too_many_findings(self):
        data = {"schema_version": 1, "findings": [sample().to_dict()] * (MAX_FINDINGS + 1)}
        with self.assertRaises(ValueError):
            Evidence.from_dict(data)

    def test_rejects_oversized_document(self):
        with self.assertRaises(ValueError):
            Evidence.from_json(" " * 5_000_001)

    def test_pr_values_are_sanitised(self):
        evidence = Evidence.from_dict(
            {
                "schema_version": 1,
                "pr": {"title": "ok", "nested": {"a": 1}, "list": [1], "n": 3, "flag": True},
            }
        )
        self.assertEqual(evidence.pr, {"title": "ok", "n": 3, "flag": True})


if __name__ == "__main__":
    unittest.main()
