import unittest

from prguard.config import Config
from prguard.models import Evidence, Finding, Outcome, Severity
from prguard.verdict import apply_config, decide


def finding(rule="x.rule", severity=Severity.LOW, file="a.py", line=1, title="t"):
    return Finding(rule=rule, severity=severity, title=title, file=file, line=line)


def evidence(*findings, truncated=None):
    return Evidence(findings=list(findings), truncated=truncated or [])


class DecideTest(unittest.TestCase):
    def test_no_findings_passes(self):
        verdict = decide(evidence(), Config())
        self.assertEqual(verdict.outcome, Outcome.PASS)
        self.assertEqual(verdict.reasons, [])

    def test_low_and_medium_pass(self):
        verdict = decide(evidence(finding(severity=Severity.MEDIUM), finding(line=2)), Config())
        self.assertEqual(verdict.outcome, Outcome.PASS)
        self.assertEqual(verdict.counts, {"medium": 1, "low": 1})

    def test_high_requires_review(self):
        verdict = decide(evidence(finding(severity=Severity.HIGH)), Config())
        self.assertEqual(verdict.outcome, Outcome.REVIEW)
        self.assertEqual(len(verdict.reasons), 1)
        self.assertIn("high x.rule", verdict.reasons[0])

    def test_critical_blocks(self):
        verdict = decide(evidence(finding(severity=Severity.CRITICAL)), Config())
        self.assertEqual(verdict.outcome, Outcome.BLOCK)

    def test_thresholds_are_configurable(self):
        config = Config(block_severity=Severity.HIGH, review_severity=Severity.MEDIUM)
        self.assertEqual(
            decide(evidence(finding(severity=Severity.HIGH)), config).outcome, Outcome.BLOCK
        )
        self.assertEqual(
            decide(evidence(finding(severity=Severity.MEDIUM)), config).outcome, Outcome.REVIEW
        )

    def test_judge_can_only_raise(self):
        high = evidence(finding(severity=Severity.HIGH))
        self.assertEqual(decide(high, Config(), Outcome.PASS).outcome, Outcome.REVIEW)
        self.assertEqual(decide(high, Config(), Outcome.BLOCK).outcome, Outcome.BLOCK)
        clean = decide(evidence(), Config(), Outcome.REVIEW)
        self.assertEqual(clean.outcome, Outcome.REVIEW)
        self.assertEqual(clean.floor, Outcome.PASS)
        self.assertIn("the judge raised the verdict", clean.reasons)

    def test_judge_cannot_lower_a_block(self):
        verdict = decide(evidence(finding(severity=Severity.CRITICAL)), Config(), Outcome.PASS)
        self.assertEqual(verdict.outcome, Outcome.BLOCK)

    def test_truncation_fails_closed(self):
        verdict = decide(evidence(truncated=["diff"]), Config())
        self.assertEqual(verdict.outcome, Outcome.REVIEW)
        self.assertTrue(any("analysis incomplete" in note for note in verdict.notes))

    def test_truncation_does_not_lower_a_block(self):
        verdict = decide(
            evidence(finding(severity=Severity.CRITICAL), truncated=["diff"]), Config()
        )
        self.assertEqual(verdict.outcome, Outcome.BLOCK)

    def test_reasons_are_capped(self):
        many = [finding(severity=Severity.HIGH, line=n) for n in range(1, 30)]
        self.assertEqual(len(decide(evidence(*many), Config()).reasons), 10)

    def test_findings_are_sorted_by_severity(self):
        verdict = decide(
            evidence(finding(severity=Severity.LOW), finding(severity=Severity.HIGH, line=2)),
            Config(),
        )
        self.assertEqual(verdict.findings[0].severity, Severity.HIGH)

    def test_to_dict(self):
        data = decide(evidence(finding(severity=Severity.HIGH)), Config()).to_dict()
        self.assertEqual(data["outcome"], "review")
        self.assertEqual(data["floor"], "review")
        self.assertEqual(len(data["findings"]), 1)


class ConfigTest(unittest.TestCase):
    def test_override_off_suppresses(self):
        config = Config(overrides={"x.rule": None})
        applied = apply_config([finding()], config)
        self.assertEqual(applied.findings, [])
        self.assertEqual(applied.suppressed, 1)
        self.assertIn("configuration applied: x.rule: off (1)", applied.notes)

    def test_overrides_cannot_hide_critical_or_secret_findings(self):
        config = Config(overrides={"x.rule": None, "secret.generic": Severity.INFO})
        critical = finding(severity=Severity.CRITICAL)
        secret = finding(rule="secret.generic", severity=Severity.MEDIUM, line=2)
        applied = apply_config([critical, secret], config)
        self.assertEqual(len(applied.findings), 2)
        self.assertEqual(applied.suppressed, 0)
        self.assertTrue(any("overrides ignored for 2" in n for n in applied.notes))
        self.assertEqual(applied.findings[1].severity, Severity.MEDIUM)

    def test_overrides_can_still_raise_critical_findings(self):
        config = Config(overrides={"secret.generic": Severity.CRITICAL})
        applied = apply_config([finding(rule="secret.generic", severity=Severity.MEDIUM)], config)
        self.assertEqual(applied.findings[0].severity, Severity.CRITICAL)

    def test_override_changes_severity(self):
        config = Config(overrides={"x.rule": Severity.CRITICAL})
        verdict = decide(evidence(finding(severity=Severity.LOW)), config)
        self.assertEqual(verdict.outcome, Outcome.BLOCK)
        self.assertTrue(any("low to critical" in n for n in verdict.notes))

    def test_allow_paths_suppresses_ordinary_findings(self):
        config = Config(allow_paths=["tests/**"])
        applied = apply_config(
            [finding(file="tests/a.py", severity=Severity.HIGH), finding(file="src/a.py")], config
        )
        self.assertEqual([f.file for f in applied.findings], ["src/a.py"])
        self.assertEqual(applied.suppressed, 1)

    def test_allow_paths_never_hides_critical_or_secrets(self):
        config = Config(allow_paths=["tests/**"])
        secret = finding(rule="secret.generic", severity=Severity.MEDIUM, file="tests/a.py")
        critical = finding(severity=Severity.CRITICAL, file="tests/b.py")
        applied = apply_config([secret, critical], config)
        self.assertEqual(len(applied.findings), 2)
        self.assertEqual(applied.suppressed, 0)
        self.assertTrue(any("ignored for 2" in note for note in applied.notes))

    def test_suppressed_count_flows_to_verdict(self):
        config = Config(allow_paths=["docs/**"])
        verdict = decide(evidence(finding(file="docs/a.md", severity=Severity.HIGH)), config)
        self.assertEqual(verdict.outcome, Outcome.PASS)
        self.assertEqual(verdict.suppressed, 1)


if __name__ == "__main__":
    unittest.main()
