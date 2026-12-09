from prguard.detectors.secrets import PATTERNS, redact
from prguard.models import Severity


def redact_text(text: str) -> tuple[str, list[tuple[str, Severity]]]:
    hits: list[tuple[str, Severity]] = []
    for pattern in PATTERNS:
        for match in pattern.regex.finditer(text):
            hits.append((pattern.rule, pattern.severity))
            text = text.replace(match.group(0), redact(match.group(0)))
    return text, hits
