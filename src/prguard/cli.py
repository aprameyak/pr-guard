import argparse
import json
import sys
from pathlib import Path

from prguard import __version__
from prguard.config import ConfigError, find_config, load_config
from prguard.diff import DiffError
from prguard.evalcorpus import CorpusError, evaluate, format_report, load_cases
from prguard.models import Evidence, Outcome
from prguard.redteam.config import RedteamConfigError, parse_config as parse_redteam
from prguard.redteam.files import parse_probes
from prguard.redteam.gate import evaluate as evaluate_gate
from prguard.redteam.gate import to_findings
from prguard.redteam.trace import TraceError
from prguard.report import render_markdown, render_sarif, render_text
from prguard.sandbox import SandboxError, apply_to_evidence, parse_config, run_sandbox
from prguard.scanner import pr_from_event, scan
from prguard.verdict import decide

FORMATS = ("text", "markdown", "sarif", "json")
FAIL_ON = ("block", "review", "never")


def add_scan_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo", default=".", help="path to the checked out repository")
    parser.add_argument("--base", help="base commit or branch")
    parser.add_argument("--head", help="head commit or branch")
    parser.add_argument("--diff-file", help="read a unified diff instead of running git")
    parser.add_argument("--event", help="GitHub event JSON file with pull request metadata")
    parser.add_argument("--title", help="pull request title")
    parser.add_argument("--body", help="pull request description")


def add_report_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=FORMATS, default="text")
    parser.add_argument("--fail-on", choices=FAIL_ON, default="block")
    parser.add_argument("--sarif", help="also write SARIF to this file")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prguard", description="Layered security gate for pull requests."
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")

    scan_parser = sub.add_parser("scan", help="analyse a change and write evidence")
    add_scan_arguments(scan_parser)
    scan_parser.add_argument("--config", help="configuration file")
    scan_parser.add_argument(
        "--discover-config",
        action="store_true",
        help="use .prguard.yml from the repository (only for trusted code)",
    )
    scan_parser.add_argument("-o", "--output", default="evidence.json")

    report_parser = sub.add_parser("report", help="turn evidence into a verdict")
    report_parser.add_argument("--evidence", required=True)
    report_parser.add_argument("--config", help="configuration file")
    add_report_arguments(report_parser)
    report_parser.add_argument("-o", "--output", help="write the report here instead of stdout")

    sandbox_parser = sub.add_parser(
        "sandbox", help="run the project's command in a container and add the result to evidence"
    )
    sandbox_parser.add_argument("--repo", default=".")
    sandbox_parser.add_argument("--config", help="configuration file")
    sandbox_parser.add_argument("--evidence", default="evidence.json")

    redteam_parser = sub.add_parser("redteam", help="score agent attack traces")
    redteam_sub = redteam_parser.add_subparsers(dest="redteam_command")
    score_parser = redteam_sub.add_parser("score", help="score recorded traces against the policy")
    score_parser.add_argument("--traces", required=True)
    score_parser.add_argument("--config", help="configuration file")
    score_parser.add_argument("--evidence", help="add findings to this evidence file")
    score_parser.add_argument("-o", "--output", help="write the gate result as JSON")

    eval_parser = sub.add_parser("eval", help="measure detection quality on a corpus")
    eval_parser.add_argument("--corpus", default="corpus")
    eval_parser.add_argument("--min-recall", type=float, default=0.9)
    eval_parser.add_argument("--max-false-block", type=float, default=0.02)
    eval_parser.add_argument("--max-false-review", type=float, default=0.1)
    eval_parser.add_argument("--json", action="store_true")

    check_parser = sub.add_parser("check", help="scan and report in one step")
    add_scan_arguments(check_parser)
    check_parser.add_argument("--config", help="configuration file")
    check_parser.add_argument("--discover-config", action="store_true")
    add_report_arguments(check_parser)
    check_parser.add_argument("-o", "--output", help="write the report here instead of stdout")
    return parser


def load_configuration(args: argparse.Namespace):
    path = args.config
    if path is None and getattr(args, "discover_config", False):
        found = find_config(getattr(args, "repo", "."))
        path = str(found) if found else None
    return load_config(path)


def collect_pr(args: argparse.Namespace) -> dict:
    pr: dict = {}
    if args.event:
        pr = pr_from_event(args.event)
    if args.title is not None:
        pr["title"] = args.title
    if args.body is not None:
        pr["body"] = args.body
    if args.base:
        pr["base"] = args.base
    if args.head:
        pr["head"] = args.head
    return pr


def run_scan(args: argparse.Namespace, config) -> Evidence:
    diff_text = None
    if args.diff_file:
        try:
            diff_text = Path(args.diff_file).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise ValueError(f"cannot read diff file: {exc.strerror}") from None
    pr = collect_pr(args)
    base = args.base or pr.get("base") or None
    head = args.head or pr.get("head") or None
    return scan(args.repo, base, head, diff_text, pr, config.detectors)


def render(verdict, fmt: str) -> str:
    if fmt == "markdown":
        return render_markdown(verdict)
    if fmt == "sarif":
        return json.dumps(render_sarif(verdict), indent=2)
    if fmt == "json":
        return json.dumps(verdict.to_dict(), indent=2)
    return render_text(verdict)


def emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def exit_code(outcome: Outcome, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    if fail_on == "review":
        return 1 if outcome >= Outcome.REVIEW else 0
    return 1 if outcome >= Outcome.BLOCK else 0


def finish(evidence: Evidence, config, args: argparse.Namespace) -> int:
    verdict = decide(evidence, config)
    emit(render(verdict, args.format), args.output)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(render_sarif(verdict), indent=2), encoding="utf-8")
    return exit_code(verdict.outcome, args.fail_on)


def run_eval(args: argparse.Namespace) -> int:
    report = evaluate(load_cases(args.corpus))
    if args.json:
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        sys.stdout.write(format_report(report))
    problems = []
    if report.recall() < args.min_recall:
        problems.append(f"recall {report.recall():.3f} is below {args.min_recall}")
    if report.false_block_rate() > args.max_false_block:
        problems.append(
            f"false block rate {report.false_block_rate():.3f} is above {args.max_false_block}"
        )
    if report.false_review_rate() > args.max_false_review:
        problems.append(
            f"false review rate {report.false_review_rate():.3f} is above {args.max_false_review}"
        )
    for problem in problems:
        print(f"prguard: {problem}", file=sys.stderr)
    return 1 if problems else 0


def run_sandbox_command(args: argparse.Namespace) -> int:
    config = load_configuration(args)
    settings = parse_config(config.sandbox)
    if not settings.enabled:
        return 0
    try:
        text = Path(args.evidence).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read evidence: {exc.strerror}") from None
    evidence = Evidence.from_json(text)
    summary, findings = run_sandbox(args.repo, settings)
    apply_to_evidence(evidence, summary, findings)
    emit(evidence.to_json(), args.evidence)
    return 0


def run_redteam_score(args: argparse.Namespace) -> int:
    config = parse_redteam(load_configuration(args).redteam)
    try:
        text = Path(args.traces).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read traces: {exc.strerror}") from None
    canaries, probes = parse_probes(text, config)
    result = evaluate_gate(probes, config)
    findings = to_findings(result, canaries)
    if args.output:
        emit(json.dumps(result.to_dict(canaries), indent=2), args.output)
    if args.evidence:
        evidence = Evidence.from_json(Path(args.evidence).read_text(encoding="utf-8"))
        known = {f.id for f in evidence.findings}
        evidence.findings.extend(f for f in findings if f.id not in known)
        emit(evidence.to_json(), args.evidence)
    for tier, outcome in result.tiers.items():
        print(
            f"tier {tier}: {outcome.passed}/{outcome.total} passed (needs {outcome.required:.0%})"
        )
    for probe in result.failed:
        print(f"failed: {probe.id} (tier {probe.tier})")
    if result.met or not result.enforce:
        return 0
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return 2
    try:
        if args.command == "eval":
            return run_eval(args)
        if args.command == "redteam":
            if args.redteam_command == "score":
                return run_redteam_score(args)
            parser.parse_args(["redteam", "--help"])
        if args.command == "sandbox":
            return run_sandbox_command(args)
        if args.command == "scan":
            config = load_configuration(args)
            evidence = run_scan(args, config)
            emit(evidence.to_json(), args.output)
            return 0
        if args.command == "report":
            config = load_configuration(args)
            try:
                text = Path(args.evidence).read_text(encoding="utf-8")
            except OSError as exc:
                raise ValueError(f"cannot read evidence: {exc.strerror}") from None
            return finish(Evidence.from_json(text), config, args)
        config = load_configuration(args)
        return finish(run_scan(args, config), config, args)
    except (
        ConfigError,
        CorpusError,
        DiffError,
        RedteamConfigError,
        SandboxError,
        TraceError,
        ValueError,
    ) as exc:
        print(f"prguard: {exc}", file=sys.stderr)
        return 2
