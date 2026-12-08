import re
from typing import Any

import yaml

from prguard.context import ScanContext
from prguard.detectors import register
from prguard.models import Finding, Severity

MAX_NODES = 50_000
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
WORKFLOW_RE = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$")
PRIVILEGED = {"pull_request_target", "workflow_run"}
FORK_TRIGGERS = {"pull_request", "pull_request_target", "pull_request_review", "issue_comment"}

INJECTABLE = re.compile(
    r"\$\{\{\s*("
    r"github\.event\.(issue|pull_request|discussion)\.(title|body)"
    r"|github\.event\.(comment|review|review_comment)\.body"
    r"|github\.event\.pages\.[^}]*\.page_name"
    r"|github\.event\.commits\.[^}]*\.(message|author\.(email|name))"
    r"|github\.event\.head_commit\.(message|author\.(email|name))"
    r"|github\.event\.pull_request\.head\.(ref|label|repo\.default_branch)"
    r"|github\.event\.workflow_run\.(head_branch|head_commit\.(message|author\.(email|name)))"
    r"|github\.head_ref"
    r")[^}]*\}\}"
)
HEAD_REF = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref|repo)|github\.head_ref"
    r"|refs/pull/|github\.event\.workflow_run\.head_(sha|branch|repository)"
)
REMOTE_EXEC = re.compile(
    r"(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"
    r"|(ba|z)?sh\s+<\(\s*(curl|wget)\b"
    r"|(curl|wget)\b[^\n]*\|\s*(sudo\s+)?python[0-9.]*\b"
)


class Map(dict):
    line = 0
    key_lines: dict[str, int]


class Seq(list):
    line = 0


class Scalar(str):
    line = 0


def convert(node: yaml.Node, memo: dict[int, Any], budget: list[int]) -> Any:
    if id(node) in memo:
        return memo[id(node)]
    budget[0] -= 1
    if budget[0] < 0:
        raise ValueError("workflow is too large to analyse")
    if isinstance(node, yaml.MappingNode):
        out = Map()
        out.line = node.start_mark.line + 1
        out.key_lines = {}
        memo[id(node)] = out
        for key_node, value_node in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                key = str(key_node.value)
            else:
                key = str(id(key_node))
            out[key] = convert(value_node, memo, budget)
            out.key_lines[key] = key_node.start_mark.line + 1
        return out
    if isinstance(node, yaml.SequenceNode):
        seq = Seq()
        seq.line = node.start_mark.line + 1
        memo[id(node)] = seq
        seq.extend(convert(item, memo, budget) for item in node.value)
        return seq
    scalar = Scalar(node.value)
    scalar.line = node.start_mark.line + 1
    memo[id(node)] = scalar
    return scalar


def load(text: str) -> Map | None:
    node = yaml.compose(text, Loader=yaml.SafeLoader)
    if node is None:
        return None
    result = convert(node, {}, [MAX_NODES])
    return result if isinstance(result, Map) else None


def triggers(doc: Map) -> set[str]:
    raw = doc.get("on")
    if isinstance(raw, Scalar):
        return {str(raw)}
    if isinstance(raw, Seq):
        return {str(item) for item in raw}
    if isinstance(raw, Map):
        return set(raw)
    return set()


def steps_of(job: Any) -> list[Map]:
    if isinstance(job, Map) and isinstance(job.get("steps"), Seq):
        return [step for step in job["steps"] if isinstance(step, Map)]
    return []


def text_of(value: Any) -> str:
    return str(value) if isinstance(value, Scalar) else ""


def analyse(path: str, text: str, changed: set[int], is_new: bool) -> list[Finding]:
    doc = load(text)
    if doc is None:
        return []
    found: list[Finding] = []
    on = triggers(doc)
    privileged = on & PRIVILEGED
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), Map) else Map()

    def touched(line: int) -> bool:
        return is_new or line in changed

    def add(rule, severity, title, line, evidence="", hint=""):
        found.append(
            Finding(
                rule=rule,
                severity=severity,
                title=title,
                file=path,
                line=line,
                evidence=evidence,
                hint=hint,
            )
        )

    if is_new:
        add(
            "workflow.new",
            Severity.LOW,
            "New workflow file",
            1,
            hint="New workflows run with repository permissions once merged",
        )

    perms = doc.get("permissions")
    if privileged and perms is None and not all(
        isinstance(job, Map) and "permissions" in job for job in jobs.values()
    ):
        add(
            "workflow.permissions-missing",
            Severity.MEDIUM,
            "Privileged trigger without explicit permissions",
            doc.key_lines.get("on", 1),
            hint="Declare a minimal permissions block",
        )
    if isinstance(perms, Scalar) and str(perms) == "write-all" and touched(perms.line):
        add(
            "workflow.permissions-write-all",
            Severity.HIGH if privileged or on & FORK_TRIGGERS else Severity.MEDIUM,
            "Workflow grants write-all permissions",
            perms.line,
            "permissions: write-all",
            "Grant only the scopes the jobs need",
        )

    for job_name, job in jobs.items():
        if not isinstance(job, Map):
            continue
        runs_on = text_of(job.get("runs-on"))
        if runs_on.startswith("self-hosted") and on & FORK_TRIGGERS:
            line = job.key_lines.get("runs-on", job.line)
            if touched(line):
                add(
                    "workflow.self-hosted-fork",
                    Severity.HIGH,
                    "Self-hosted runner reachable from pull requests",
                    line,
                    f"runs-on: {runs_on}",
                    "Use ephemeral hosted runners for untrusted code",
                )
        job_perms = job.get("permissions")
        if (
            isinstance(job_perms, Scalar)
            and str(job_perms) == "write-all"
            and touched(job_perms.line)
        ):
            add(
                "workflow.permissions-write-all",
                Severity.HIGH if privileged or on & FORK_TRIGGERS else Severity.MEDIUM,
                f"Job {job_name} grants write-all permissions",
                job_perms.line,
                "permissions: write-all",
                "Grant only the scopes the job needs",
            )
        for step in steps_of(job):
            uses = text_of(step.get("uses"))
            run = text_of(step.get("run"))
            with_ = step.get("with") if isinstance(step.get("with"), Map) else Map()
            if uses:
                check_uses(uses, step.get("uses").line, touched, add)
            if uses.startswith("actions/checkout") and privileged:
                refs = " ".join(
                    text_of(with_.get(key)) for key in ("ref", "repository")
                )
                if HEAD_REF.search(refs):
                    line = step.get("uses").line
                    if touched(line) or any(
                        touched(with_.get(k).line) for k in ("ref", "repository") if k in with_
                    ):
                        add(
                            "workflow.pwn-request",
                            Severity.CRITICAL,
                            "Privileged workflow checks out pull request code",
                            line,
                            f"{sorted(privileged)[0]} + checkout {refs.strip()}",
                            "Run untrusted code in a pull_request workflow without secrets",
                        )
            if run:
                run_line = step.get("run").line
                check_text(run, run_line, "run", touched, add)
            if uses.startswith("actions/github-script"):
                script = text_of(with_.get("script"))
                if script:
                    check_text(script, with_.get("script").line, "script", touched, add)
    return found


def check_uses(uses, line, touched, add):
    if uses.startswith(("./", "docker://")):
        return
    name, _, ref = uses.partition("@")
    if not ref or SHA_RE.match(ref) or not touched(line):
        return
    first_party = name.startswith(("actions/", "github/"))
    add(
        "workflow.unpinned-action",
        Severity.LOW if first_party else Severity.MEDIUM,
        f"Action {name} is not pinned to a commit SHA",
        line,
        uses,
        "Pin to a full commit SHA so a moved tag cannot change what runs",
    )


def check_text(text, line, kind, touched, add):
    if not touched(line):
        return
    match = INJECTABLE.search(text)
    if match:
        add(
            "workflow.script-injection",
            Severity.HIGH,
            f"Untrusted value interpolated into {kind}",
            line,
            match.group(0),
            "Pass the value through an environment variable and quote it",
        )
    remote = REMOTE_EXEC.search(text)
    if remote:
        add(
            "workflow.remote-exec",
            Severity.HIGH,
            "Workflow downloads and executes a script",
            line,
            remote.group(0),
            "Download, verify a checksum, then run",
        )


@register("workflows")
def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for file in ctx.files:
        if file.status == "deleted" or not WORKFLOW_RE.match(file.path):
            continue
        text = ctx.read(file.path)
        if text is None:
            findings.append(
                Finding(
                    rule="workflow.unreadable",
                    severity=Severity.MEDIUM,
                    title="Workflow file could not be read for analysis",
                    file=file.path,
                    hint="Review this workflow change manually",
                )
            )
            continue
        changed = {line.number for line in file.added}
        try:
            findings.extend(analyse(file.path, text, changed, file.status == "added"))
        except (yaml.YAMLError, ValueError) as exc:
            findings.append(
                Finding(
                    rule="workflow.invalid",
                    severity=Severity.MEDIUM,
                    title="Workflow file could not be parsed",
                    file=file.path,
                    evidence=str(exc).splitlines()[0] if str(exc) else "",
                    hint="Review this workflow change manually",
                )
            )
    return findings
