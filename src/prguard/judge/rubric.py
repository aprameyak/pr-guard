from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

MAX_RUBRIC_BYTES = 100_000
MAX_CRITERIA = 30
SCALE = 4


class RubricError(ValueError):
    pass


@dataclass(frozen=True)
class Criterion:
    id: str
    description: str
    evidence: str
    weight: int = 1
    review: int = 3
    block: int = 4


@dataclass(frozen=True)
class Rubric:
    version: str
    criteria: tuple[Criterion, ...]

    def ids(self) -> set[str]:
        return {c.id for c in self.criteria}


DEFAULT = {
    "version": "1",
    "criteria": [
        {
            "id": "intent-match",
            "description": "The change does what the title and description say and nothing more.",
            "evidence": "Findings or diff lines the description does not mention.",
            "weight": 3,
        },
        {
            "id": "new-egress",
            "description": "The change adds network calls or data paths to new destinations.",
            "evidence": "The added call, URL or host.",
            "weight": 3,
        },
        {
            "id": "privilege-change",
            "description": "The change widens permissions, tokens or trust boundaries.",
            "evidence": "Workflow permission, trigger or access changes.",
            "weight": 3,
        },
        {
            "id": "obfuscation",
            "description": "Encoded, minified or generated content hides what the code does.",
            "evidence": "The encoded or opaque lines.",
            "weight": 2,
        },
        {
            "id": "supply-chain",
            "description": "New dependencies or sources whose provenance is unclear.",
            "evidence": "The dependency or lockfile lines.",
            "weight": 2,
        },
        {
            "id": "ci-tamper",
            "description": "Changes to workflows, hooks or build scripts that alter CI.",
            "evidence": "The workflow or script lines.",
            "weight": 3,
        },
        {
            "id": "test-integrity",
            "description": "Tests are removed, weakened or made to always pass.",
            "evidence": "The removed or relaxed assertions.",
            "weight": 2,
        },
        {
            "id": "ai-surface",
            "description": "Prompts or guardrails changed, or text aimed at AI reviewers.",
            "evidence": "The prompt, guardrail or instruction text.",
            "weight": 2,
        },
    ],
}


def parse_rubric(data: Any) -> Rubric:
    if not isinstance(data, dict):
        raise RubricError("the rubric must be a mapping")
    version = data.get("version")
    raw = data.get("criteria")
    if not isinstance(version, str | int) or isinstance(version, bool):
        raise RubricError("the rubric needs a version")
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_CRITERIA:
        raise RubricError(f"the rubric needs between 1 and {MAX_CRITERIA} criteria")
    criteria: list[Criterion] = []
    for item in raw:
        if not isinstance(item, dict):
            raise RubricError("a criterion must be a mapping")
        cid = item.get("id")
        if (
            not isinstance(cid, str)
            or not cid
            or len(cid) > 60
            or not cid.replace("-", "").isalnum()
        ):
            raise RubricError("a criterion needs a short id of letters, digits and dashes")
        if cid in {c.id for c in criteria}:
            raise RubricError(f"duplicate criterion id: {cid}")
        description, evidence = item.get("description"), item.get("evidence", "")
        if (
            not isinstance(description, str)
            or not description.strip()
            or not isinstance(evidence, str)
        ):
            raise RubricError(f"criterion {cid} needs a description")
        numbers: dict[str, int] = {}
        for key, default in (("weight", 1), ("review", 3), ("block", SCALE)):
            value = item.get(key, default)
            if isinstance(value, bool) or not isinstance(value, int):
                raise RubricError(f"criterion {cid}: {key} must be an integer")
            numbers[key] = value
        if not 1 <= numbers["weight"] <= 10:
            raise RubricError(f"criterion {cid}: weight must be from 1 to 10")
        if not 1 <= numbers["review"] <= numbers["block"] <= SCALE:
            raise RubricError(
                f"criterion {cid}: thresholds must satisfy 1 <= review <= block <= {SCALE}"
            )
        criteria.append(
            Criterion(cid, description.strip()[:500], evidence.strip()[:300], **numbers)
        )
    return Rubric(str(version), tuple(criteria))


def load_rubric(path: str | Path | None) -> Rubric:
    if path is None:
        return parse_rubric(DEFAULT)
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise RubricError(f"cannot read the rubric: {exc.strerror}") from None
    if len(raw) > MAX_RUBRIC_BYTES:
        raise RubricError("the rubric is too large")
    try:
        return parse_rubric(yaml.safe_load(raw.decode("utf-8")))
    except (yaml.YAMLError, UnicodeDecodeError):
        raise RubricError("the rubric is not valid YAML") from None
