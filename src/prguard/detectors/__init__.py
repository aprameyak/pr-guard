import importlib
from collections.abc import Callable

from prguard.context import ScanContext
from prguard.models import Finding, Severity

Detector = Callable[[ScanContext], list[Finding]]

REGISTRY: dict[str, Detector] = {}

BUILTIN = [
    "prguard.detectors.workflows",
    "prguard.detectors.secrets",
    "prguard.detectors.unicode",
    "prguard.detectors.code",
    "prguard.detectors.dependencies",
    "prguard.detectors.injection",
    "prguard.detectors.hygiene",
]


def register(name: str) -> Callable[[Detector], Detector]:
    def wrap(func: Detector) -> Detector:
        REGISTRY[name] = func
        return func

    return wrap


def run_detectors(ctx: ScanContext, enabled: list[str] | None = None) -> list[Finding]:
    for module in BUILTIN:
        importlib.import_module(module)

    names = sorted(REGISTRY) if enabled is None else enabled
    findings: list[Finding] = []
    for name in names:
        detector = REGISTRY.get(name)
        if detector is None:
            findings.append(
                Finding(
                    rule="detector.unknown",
                    severity=Severity.HIGH,
                    title=f"Detector {name} is not available",
                    hint="Check the detectors list in the configuration",
                )
            )
            continue
        try:
            findings.extend(detector(ctx))
        except Exception as exc:
            findings.append(
                Finding(
                    rule="detector.error",
                    severity=Severity.HIGH,
                    title=f"Detector {name} failed",
                    evidence=f"{type(exc).__name__}: {exc}",
                    hint="Treat the change as unchecked for this detector",
                )
            )
    return dedupe(findings)


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    for finding in findings:
        seen.setdefault(finding.id, finding)
    ordered = list(seen.values())
    ordered.sort(key=lambda f: (-int(f.severity), f.file or "", f.line or 0, f.rule))
    return ordered
