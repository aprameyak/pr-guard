import json
from pathlib import Path
from typing import Any

from prguard.context import ScanContext, dir_reader
from prguard.detectors import run_detectors
from prguard.diff import git_diff_checked, parse_diff
from prguard.models import MAX_FINDINGS, Evidence

MAX_EVENT_BYTES = 5_000_000
PR_KEYS = ("title", "body", "number", "author", "base", "head", "repository")


def pr_from_event(path: str | Path) -> dict[str, Any]:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read event file: {exc.strerror}") from None
    if len(raw) > MAX_EVENT_BYTES:
        raise ValueError("event file is too large")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise ValueError("event file is not valid JSON") from None
    pull = data.get("pull_request") if isinstance(data, dict) else None
    if not isinstance(pull, dict):
        raise ValueError("event file has no pull_request")
    user = pull.get("user") if isinstance(pull.get("user"), dict) else {}
    base = pull.get("base") if isinstance(pull.get("base"), dict) else {}
    head = pull.get("head") if isinstance(pull.get("head"), dict) else {}
    repo = data.get("repository") if isinstance(data.get("repository"), dict) else {}
    return {
        "title": pull.get("title") or "",
        "body": pull.get("body") or "",
        "number": pull.get("number"),
        "author": user.get("login") or "",
        "base": base.get("sha") or "",
        "head": head.get("sha") or "",
        "repository": repo.get("full_name") or "",
    }


def clean_pr(pr: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key in PR_KEYS:
        value = pr.get(key)
        if isinstance(value, str | int | float | bool) or value is None:
            cleaned[key] = value
    return cleaned


def scan(
    repo: str | Path,
    base: str | None = None,
    head: str | None = None,
    diff_text: str | None = None,
    pr: dict[str, Any] | None = None,
    detectors: list[str] | None = None,
) -> Evidence:
    truncated: list[str] = []
    if diff_text is None:
        if not base or not head:
            raise ValueError("base and head are required unless a diff is given")
        diff_text, was_truncated = git_diff_checked(base, head, str(repo))
        if was_truncated:
            truncated.append("diff")
    files = parse_diff(diff_text)
    pr = clean_pr(pr or {})
    ctx = ScanContext(
        files=files,
        pr={k: v for k, v in pr.items() if isinstance(v, str)},
        reader=dir_reader(repo),
    )
    findings = run_detectors(ctx, detectors)
    if len(findings) > MAX_FINDINGS:
        findings = findings[:MAX_FINDINGS]
        truncated.append("findings")
    return Evidence(findings=findings, pr=pr, truncated=truncated)
