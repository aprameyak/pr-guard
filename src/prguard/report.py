import re
from typing import Any

from prguard import __version__
from prguard.models import Finding, Outcome, Severity
from prguard.verdict import Verdict

MAX_TABLE_ROWS = 25
MAX_DETAIL_ROWS = 200
LABELS = {Outcome.PASS: "PASS", Outcome.REVIEW: "REVIEW", Outcome.BLOCK: "BLOCK"}
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩]")
MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+\-.!|~@:&])")


def plain(text: str, limit: int = 200) -> str:
    text = CONTROL.sub("", text).replace("\n", " ").replace("\r", " ")
    return text[:limit]


def prose(text: str, limit: int = 200) -> str:
    return MARKDOWN_SPECIAL.sub(r"\\\1", plain(text, limit))


def code(text: str, limit: int = 200) -> str:
    cleaned = plain(text, limit).replace("`", "'").replace("|", "\\|")
    return f"`{cleaned}`" if cleaned else ""


def location(finding: Finding) -> str:
    if not finding.file:
        return ""
    where = f"{finding.file}:{finding.line}" if finding.line else finding.file
    return code(where, 120)


def row(finding: Finding) -> str:
    detail = code(finding.evidence, 120) if finding.evidence else ""
    return (
        f"| {finding.severity.name.lower()} | {code(finding.rule, 60)} | "
        f"{prose(finding.title, 120)} | {location(finding)} | {detail} |"
    )


TABLE_HEADER = "| Severity | Rule | What | Where | Evidence |\n| --- | --- | --- | --- | --- |"


def render_markdown(verdict: Verdict) -> str:
    lines = ["<!-- prguard -->", f"## pr-guard: {LABELS[verdict.outcome]}", ""]
    if verdict.reasons:
        lines.append("**Why**")
        lines.extend(f"- {prose(reason, 220)}" for reason in verdict.reasons)
        lines.append("")
    elif verdict.outcome == Outcome.PASS:
        lines.append("No blocking findings.")
        lines.append("")
    counts = ", ".join(
        f"{count} {name}" for name, count in sorted(verdict.counts.items(), key=_order)
    )
    summary = f"Findings: {counts}." if counts else "Findings: none."
    if verdict.suppressed:
        summary += f" {verdict.suppressed} suppressed by configuration."
    lines.append(summary)
    lines.append("")
    top = verdict.findings[:MAX_TABLE_ROWS]
    if top:
        lines.append(TABLE_HEADER)
        lines.extend(row(finding) for finding in top)
        lines.append("")
    if len(verdict.findings) > MAX_TABLE_ROWS:
        rest = verdict.findings[MAX_TABLE_ROWS:MAX_DETAIL_ROWS]
        lines.append(
            f"<details><summary>{len(verdict.findings) - MAX_TABLE_ROWS} more findings</summary>"
        )
        lines.append("")
        lines.append(TABLE_HEADER)
        lines.extend(row(finding) for finding in rest)
        if len(verdict.findings) > MAX_DETAIL_ROWS:
            lines.append("")
            lines.append(f"{len(verdict.findings) - MAX_DETAIL_ROWS} further findings omitted.")
        lines.append("")
        lines.append("</details>")
        lines.append("")
    if verdict.sandbox and verdict.sandbox.get("ran") is not None:
        lines.append(prose(sandbox_line(verdict.sandbox), 400))
        lines.append("")
    if verdict.judge:
        lines.append(f"Judge: {prose(str(verdict.judge.get('summary', '')), 300)}")
        lines.append("")
    for note in verdict.notes:
        lines.append(f"> {prose(note, 240)}")
    if verdict.notes:
        lines.append("")
    lines.append(f"<sub>pr-guard {__version__}</sub>")
    return "\n".join(lines) + "\n"


def sandbox_line(sandbox: dict[str, Any]) -> str:
    if not sandbox.get("ran"):
        return f"Sandbox: not run ({plain(str(sandbox.get('reason', 'not run')), 200)})."
    status = "timed out" if sandbox.get("timed_out") else f"exit {sandbox.get('exit_code')}"
    pinned = "" if sandbox.get("image_pinned") else ", image not pinned by digest"
    return (
        f"Sandbox: {status} in {sandbox.get('duration_seconds')}s with no network{pinned} "
        f"({plain(str(sandbox.get('image', '')), 80)})."
    )


def _order(item: tuple[str, int]) -> int:
    return -Severity.parse(item[0])


def render_text(verdict: Verdict) -> str:
    lines = [f"pr-guard: {LABELS[verdict.outcome]}"]
    for reason in verdict.reasons:
        lines.append(f"  - {plain(reason, 240)}")
    for finding in verdict.findings[:MAX_DETAIL_ROWS]:
        where = (
            f" {finding.file}:{finding.line}"
            if finding.file and finding.line
            else (f" {finding.file}" if finding.file else "")
        )
        lines.append(
            f"{finding.severity.name.lower():8} {plain(finding.rule, 60)}{where}: "
            f"{plain(finding.title, 160)}"
        )
    if verdict.sandbox and verdict.sandbox.get("ran") is not None:
        lines.append(sandbox_line(verdict.sandbox))
    for note in verdict.notes:
        lines.append(f"note: {plain(note, 240)}")
    return "\n".join(lines) + "\n"


def render_sarif(verdict: Verdict) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for finding in verdict.findings:
        rules.setdefault(
            finding.rule,
            {
                "id": finding.rule,
                "name": finding.rule,
                "shortDescription": {"text": plain(finding.title, 120)},
                "help": {"text": plain(finding.hint or finding.title, 300)},
                "defaultConfiguration": {"level": SARIF_LEVEL[finding.severity]},
            },
        )
        result: dict[str, Any] = {
            "ruleId": finding.rule,
            "level": SARIF_LEVEL[finding.severity],
            "message": {
                "text": plain(
                    finding.title + (": " + finding.evidence if finding.evidence else ""), 400
                )
            },
            "partialFingerprints": {"prguard/v1": finding.id},
        }
        if finding.file:
            region = {"startLine": finding.line} if finding.line else None
            physical: dict[str, Any] = {"artifactLocation": {"uri": finding.file}}
            if region:
                physical["region"] = region
            result["locations"] = [{"physicalLocation": physical}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pr-guard",
                        "version": __version__,
                        "informationUri": "https://github.com/aprameyak/pr-guard",
                        "rules": sorted(rules.values(), key=lambda r: r["id"]),
                    }
                },
                "results": results,
            }
        ],
    }
