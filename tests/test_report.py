import json
import re
import unittest

from prguard.config import Config
from prguard.models import Evidence, Finding, Severity
from prguard.report import code, plain, prose, render_markdown, render_sarif, render_text
from prguard.verdict import decide


def finding(**kwargs):
    base = dict(
        rule="code.decode-exec",
        severity=Severity.HIGH,
        title="Decoded data is executed",
        file="src/app.py",
        line=7,
        evidence="exec(base64.b64decode(x))",
        hint="Fix it",
    )
    base.update(kwargs)
    return Finding(**base)


def verdict(*findings, truncated=None, config=None):
    return decide(Evidence(findings=list(findings), truncated=truncated or []), config or Config())


class MarkdownTest(unittest.TestCase):
    def test_report_starts_with_the_update_marker(self):
        self.assertTrue(render_markdown(verdict()).startswith("<!-- prguard -->\n"))

    def test_pass_report(self):
        text = render_markdown(verdict())
        self.assertIn("## pr-guard: PASS", text)
        self.assertIn("No blocking findings.", text)
        self.assertIn("Findings: none.", text)

    def test_review_report_with_table(self):
        text = render_markdown(verdict(finding()))
        self.assertIn("## pr-guard: REVIEW", text)
        self.assertIn("| high | `code.decode-exec` |", text)
        self.assertIn("`src/app.py:7`", text)
        self.assertIn("1 high", text)

    def test_block_report(self):
        text = render_markdown(verdict(finding(severity=Severity.CRITICAL)))
        self.assertIn("## pr-guard: BLOCK", text)
        self.assertIn("**Why**", text)

    def test_untrusted_text_cannot_inject_markdown(self):
        nasty = finding(
            title="Hi @octocat [click](http://evil.example) <img src=x onerror=alert(1)> | x",
            evidence="`` ` @team ](http://evil) \n\n# heading",
            file="a|b`c.py",
        )
        text = render_markdown(verdict(nasty))
        row = [line for line in text.splitlines() if line.startswith("| high")][0]
        self.assertEqual(len(re.findall(r"(?<!\\)\|", row)), 6)
        self.assertIsNone(re.search(r"(?<!\\)<img", text))
        self.assertNotIn("](http://evil.example)", text)
        self.assertNotIn("\n# heading", text)
        self.assertNotIn("@octocat", text.replace("\\@octocat", ""))

    def test_invisible_characters_are_removed(self):
        text = render_markdown(verdict(finding(evidence="a‮b​c")))
        self.assertNotIn("‮", text)
        self.assertNotIn("​", text)

    def test_many_findings_are_collapsed(self):
        many = [finding(line=n) for n in range(1, 60)]
        text = render_markdown(verdict(*many))
        self.assertIn("<details><summary>34 more findings</summary>", text)
        self.assertEqual(len([ln for ln in text.splitlines() if ln.startswith("| high")]), 59)

    def test_very_many_findings_are_omitted(self):
        many = [finding(line=n) for n in range(1, 260)]
        text = render_markdown(verdict(*many))
        self.assertIn("further findings omitted", text)

    def test_notes_and_suppressions(self):
        config = Config(allow_paths=["docs/**"])
        text = render_markdown(
            verdict(finding(file="docs/a.md"), finding(line=2), truncated=["diff"], config=config)
        )
        self.assertIn("1 suppressed by configuration", text)
        self.assertIn("analysis incomplete", text)

    def test_judge_summary(self):
        v = verdict(finding())
        v.judge = {"summary": "Looks risky"}
        self.assertIn("Judge: Looks risky", render_markdown(v))


class TextTest(unittest.TestCase):
    def test_text_report(self):
        text = render_text(
            verdict(finding(), finding(rule="x.y", severity=Severity.LOW, line=None))
        )
        self.assertIn("pr-guard: REVIEW", text)
        self.assertIn("high     code.decode-exec src/app.py:7: Decoded data is executed", text)
        self.assertIn("low      x.y src/app.py:", text)


class SarifTest(unittest.TestCase):
    def test_structure(self):
        sarif = render_sarif(
            verdict(finding(), finding(severity=Severity.LOW, rule="a.b", line=None))
        )
        json.dumps(sarif)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "pr-guard")
        self.assertEqual(
            [r["id"] for r in run["tool"]["driver"]["rules"]], ["a.b", "code.decode-exec"]
        )
        high = [r for r in run["results"] if r["ruleId"] == "code.decode-exec"][0]
        self.assertEqual(high["level"], "error")
        self.assertEqual(high["locations"][0]["physicalLocation"]["region"]["startLine"], 7)
        self.assertIn("prguard/v1", high["partialFingerprints"])
        low = [r for r in run["results"] if r["ruleId"] == "a.b"][0]
        self.assertEqual(low["level"], "note")
        self.assertNotIn("region", low["locations"][0]["physicalLocation"])

    def test_findings_without_files(self):
        sarif = render_sarif(verdict(finding(file=None, line=None)))
        self.assertNotIn("locations", sarif["runs"][0]["results"][0])

    def test_empty(self):
        self.assertEqual(render_sarif(verdict())["runs"][0]["results"], [])


class HelperTest(unittest.TestCase):
    def test_helpers(self):
        self.assertEqual(plain("a\nb\x00c"), "a bc")
        self.assertEqual(code("a`b"), "`a'b`")
        self.assertEqual(code(""), "")
        self.assertEqual(prose("a_b*c"), "a\\_b\\*c")
        self.assertEqual(len(plain("x" * 500, 50)), 50)


if __name__ == "__main__":
    unittest.main()
