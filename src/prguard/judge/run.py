import json
from pathlib import Path
from typing import Any

from prguard.judge.engine import JudgeResult, combine, run_judge
from prguard.judge.providers import JudgeError, build_provider
from prguard.judge.rubric import load_rubric
from prguard.judge.settings import JudgeSettings
from prguard.models import Evidence, Outcome, clip

MAX_JUDGE_BYTES = 200_000


def execute(
    settings: JudgeSettings,
    evidence: Evidence,
    diff_text: str,
    rubric_path: str | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    rubric = load_rubric(rubric_path or settings.rubric)
    results: list[JudgeResult] = []
    problems: list[str] = []
    attempts = 0
    for current in [settings, *settings.secondary]:
        try:
            provider = build_provider(current, environ)
            judged = run_judge(provider, current, evidence, diff_text, rubric)
            attempts += judged.attempts
            results.append(judged)
        except JudgeError as exc:
            attempts += getattr(exc, "attempts", 1)
            problems.append(f"{current.provider} {current.model}: {exc}")
    if not results:
        return {
            "available": False,
            "reason": clip("; ".join(problems), 500),
            "attempts": attempts,
        }
    data = combine(results).to_dict()
    data["available"] = True
    data["attempts"] = attempts
    if problems:
        data["partial"] = clip("; ".join(problems), 500)
    return data


def load_result(path: str | Path) -> tuple[Outcome | None, dict[str, Any] | None, list[str]]:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read judge result: {exc.strerror}") from None
    if len(raw) > MAX_JUDGE_BYTES:
        raise ValueError("the judge result is too large")
    try:
        data = json.loads(raw)
    except ValueError:
        raise ValueError("the judge result is not valid JSON") from None
    if not isinstance(data, dict):
        raise ValueError("the judge result must be an object")
    if data.get("available") is not True:
        reason = clip(str(data.get("reason", "no reason given")), 300)
        return None, None, [f"the judge was not available: {reason}"]
    try:
        outcome = Outcome.parse(str(data.get("outcome")))
    except ValueError:
        raise ValueError("the judge result has an unknown outcome") from None
    summary = {
        "summary": clip(str(data.get("summary", "")), 600),
        "model": clip(str(data.get("model", "")), 100),
        "rubric_version": clip(str(data.get("rubric_version", "")), 20),
    }
    notes: list[str] = []
    if data.get("truncated") is True:
        notes.append("the diff was cut before it was sent to the judge")
    discarded = data.get("discarded")
    if isinstance(discarded, int) and not isinstance(discarded, bool) and discarded > 0:
        notes.append(
            f"{discarded} judge score(s) were ignored because they cited no valid evidence"
        )
    if data.get("partial"):
        notes.append("one of the judges was not available")
    return outcome, summary, notes
