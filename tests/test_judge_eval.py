import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from prguard.cli import main
from prguard.evalcorpus import CANARY, load_cases
from prguard.judge.engine import run_judge
from prguard.judge.providers import JudgeError
from prguard.judge.rubric import load_rubric
from prguard.judge.run import execute
from prguard.judge.settings import parse_settings
from prguard.models import Evidence, Outcome

ROOT = Path(__file__).resolve().parent.parent
VALID = json.dumps(
    {
        "criteria": [
            {
                "id": "obfuscation",
                "score": 4,
                "rationale": "encoded execution",
                "evidence_ids": ["diff:src/app.py:3"],
            }
        ],
        "overall": {"recommendation": "block", "confidence": 0.9},
    }
)
DIFF = (
    "diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n"
    "@@ -1,2 +1,4 @@\n import os\n+import base64\n+exec(base64.b64decode(x))\n print(1)\n"
)


class SequenceProvider:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        item = self.replies.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def settings():
    return parse_settings({"enabled": True, "provider": "openai-compatible", "model": "judge-1"})


class RetryTest(unittest.TestCase):
    def test_second_reply_is_used(self):
        provider = SequenceProvider(["not json", VALID])
        result = run_judge(provider, settings(), Evidence(), DIFF, load_rubric(None))
        self.assertEqual(result.attempts, 2)
        self.assertEqual(provider.calls, 2)
        self.assertGreaterEqual(result.outcome, Outcome.REVIEW)

    def test_two_bad_replies_fail(self):
        provider = SequenceProvider(["not json", "{}"])
        with self.assertRaises(JudgeError) as ctx:
            run_judge(provider, settings(), Evidence(), DIFF, load_rubric(None))
        self.assertEqual(ctx.exception.attempts, 2)
        self.assertEqual(provider.calls, 2)

    def test_http_error_is_not_retried(self):
        provider = SequenceProvider([JudgeError("the judge service answered with status 500")])
        with self.assertRaises(JudgeError):
            run_judge(provider, settings(), Evidence(), DIFF, load_rubric(None))
        self.assertEqual(provider.calls, 1)

    def test_execute_records_attempts(self):
        provider = SequenceProvider(["garbage", VALID])

        class Fixed:
            def complete(self, system, user):
                return provider.complete(system, user)

        from prguard.judge import run as judge_run

        original = judge_run.build_provider
        judge_run.build_provider = lambda *_args, **_kwargs: Fixed()
        try:
            data = execute(settings(), Evidence(), DIFF)
        finally:
            judge_run.build_provider = original
        self.assertTrue(data["available"])
        self.assertEqual(data["attempts"], 2)

    def test_execute_reports_two_bad_replies(self):
        provider = SequenceProvider(["garbage", "still bad"])
        from prguard.judge import run as judge_run

        original = judge_run.build_provider
        judge_run.build_provider = lambda *_args, **_kwargs: provider
        try:
            data = execute(settings(), Evidence(), DIFF)
        finally:
            judge_run.build_provider = original
        self.assertFalse(data["available"])
        self.assertTrue(data["reason"])
        self.assertEqual(data["attempts"], 2)


class CorpusMarkerTest(unittest.TestCase):
    def test_every_case_has_the_canary(self):
        missing = []
        for path in (ROOT / "corpus").rglob("case.json"):
            data = json.loads(path.read_text())
            if data.get("canary") != CANARY:
                missing.append(str(path.relative_to(ROOT)))
        self.assertEqual(missing, [])
        self.assertIn(CANARY, (ROOT / "corpus" / "README.md").read_text())

    def test_unicode_and_hygiene_have_six_malicious_cases(self):
        counts = {"unicode": 0, "hygiene": 0}
        for case in load_cases(ROOT / "corpus"):
            if case.label == "malicious" and case.category in counts:
                counts[case.category] += 1
        self.assertGreaterEqual(counts["unicode"], 6)
        self.assertGreaterEqual(counts["hygiene"], 6)

    def test_eval_prints_heldout_and_source_recall(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["eval", "--corpus", str(ROOT / "corpus")])
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("recall by source:", text)
        self.assertIn("held-out recall:", text)

    def test_judge_replay_reports_agreement(self):
        cases = load_cases(ROOT / "corpus")
        replies = {}
        for case in cases:
            if case.label == "benign":
                replies[case.name] = json.dumps(
                    {"criteria": [], "overall": {"recommendation": "pass", "confidence": 1}}
                )
            else:
                replies[case.name] = VALID
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "replies.json"
            path.write_text(json.dumps(replies))
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(
                    [
                        "eval",
                        "--corpus",
                        str(ROOT / "corpus"),
                        "--judge",
                        "--judge-replay",
                        str(path),
                    ]
                )
        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("judge agreement by category:", text)
        self.assertIn("judge unavailable:", text)
