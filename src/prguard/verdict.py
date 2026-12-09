from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from prguard.config import Config, path_allowed
from prguard.models import Evidence, Finding, Outcome, Severity

MAX_REASONS = 10


@dataclass
class Applied:
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)
    suppressed: int = 0


@dataclass
class Verdict:
    outcome: Outcome
    floor: Outcome
    reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    suppressed: int = 0
    judge: dict[str, Any] | None = None
    sandbox: dict[str, Any] | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome.name.lower(),
            "floor": self.floor.name.lower(),
            "reasons": self.reasons,
            "notes": self.notes,
            "counts": self.counts,
            "suppressed": self.suppressed,
            "judge": self.judge,
            "sandbox": self.sandbox,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def protected(finding: Finding) -> bool:
    return finding.severity == Severity.CRITICAL or finding.rule.startswith("secret.")


def apply_config(findings: list[Finding], config: Config) -> Applied:
    kept: list[Finding] = []
    notes: list[str] = []
    suppressed = 0
    ignored_allow = 0
    ignored_override = 0
    override_counts: Counter[str] = Counter()
    for finding in findings:
        if finding.rule in config.overrides:
            target = config.overrides[finding.rule]
            lowering = target is None or target < finding.severity
            if lowering and protected(finding):
                ignored_override += 1
            elif target is None:
                suppressed += 1
                override_counts[f"{finding.rule}: off"] += 1
                continue
            elif target != finding.severity:
                override_counts[
                    f"{finding.rule}: {finding.severity.name.lower()} to {target.name.lower()}"
                ] += 1
                finding = Finding(
                    rule=finding.rule,
                    severity=target,
                    title=finding.title,
                    file=finding.file,
                    line=finding.line,
                    evidence=finding.evidence,
                    hint=finding.hint,
                )
        if path_allowed(config.allow_paths, finding.file):
            if protected(finding):
                ignored_allow += 1
            else:
                suppressed += 1
                override_counts["allow_paths"] += 1
                continue
        kept.append(finding)
    for label, count in sorted(override_counts.items()):
        notes.append(f"configuration applied: {label} ({count})")
    if ignored_override:
        notes.append(f"overrides ignored for {ignored_override} critical or secret finding(s)")
    if ignored_allow:
        notes.append(f"allow_paths ignored for {ignored_allow} critical or secret finding(s)")
    return Applied(kept, notes, suppressed)


def describe(finding: Finding) -> str:
    where = ""
    if finding.file:
        where = f" ({finding.file}:{finding.line})" if finding.line else f" ({finding.file})"
    return f"{finding.severity.name.lower()} {finding.rule}: {finding.title}{where}"


def decide(
    evidence: Evidence,
    config: Config,
    judge_outcome: Outcome | None = None,
    judge_summary: dict[str, Any] | None = None,
) -> Verdict:
    applied = apply_config(evidence.findings, config)
    findings = sorted(
        applied.findings, key=lambda f: (-int(f.severity), f.file or "", f.line or 0, f.rule)
    )
    top = findings[0].severity if findings else None
    floor = Outcome.PASS
    reasons: list[str] = []
    if top is not None and top >= config.block_severity:
        floor = Outcome.BLOCK
    elif top is not None and top >= config.review_severity:
        floor = Outcome.REVIEW
    if floor != Outcome.PASS:
        threshold = config.block_severity if floor == Outcome.BLOCK else config.review_severity
        reasons = [describe(f) for f in findings if f.severity >= threshold][:MAX_REASONS]
    notes = list(applied.notes)
    if evidence.truncated:
        notes.append("analysis incomplete: " + ", ".join(evidence.truncated))
        if floor == Outcome.PASS:
            floor = Outcome.REVIEW
            reasons.append("analysis was truncated, so the change cannot be fully checked")
    outcome = floor
    if judge_outcome is not None and judge_outcome > floor:
        outcome = judge_outcome
        reasons.append("the judge raised the verdict")
    counts = Counter(f.severity.name.lower() for f in findings)
    return Verdict(
        outcome=outcome,
        floor=floor,
        reasons=reasons,
        notes=notes,
        counts=dict(counts),
        suppressed=applied.suppressed,
        judge=judge_summary,
        sandbox=evidence.sandbox,
        findings=findings,
    )
