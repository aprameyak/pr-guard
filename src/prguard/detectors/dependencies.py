import json
import re
import tomllib
from dataclasses import dataclass

from prguard.context import ScanContext
from prguard.data.popular import BY_ECOSYSTEM
from prguard.detectors import register
from prguard.models import Finding, Severity

INSTALL_SCRIPTS = {
    "preinstall": Severity.HIGH,
    "install": Severity.HIGH,
    "postinstall": Severity.HIGH,
    "prepare": Severity.MEDIUM,
    "prepack": Severity.MEDIUM,
}
NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


@dataclass
class Dep:
    ecosystem: str
    name: str
    spec: str
    line: int
    file: str


def normalise(name: str, ecosystem: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def distance(a: str, b: str, limit: int = 2) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


def transposed(a: str, b: str) -> bool:
    if len(a) != len(b) or a == b:
        return False
    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    if len(diffs) != 2 or diffs[1] != diffs[0] + 1:
        return False
    first, second = diffs
    return a[first] == b[second] and a[second] == b[first]


def lookalike(name: str, ecosystem: str) -> str | None:
    popular = BY_ECOSYSTEM.get(ecosystem, frozenset())
    key = normalise(name.split("/")[-1] if ecosystem == "npm" else name, ecosystem)
    if ecosystem == "npm" and name.startswith("@"):
        return None
    if key in popular or normalise(name, ecosystem) in popular or len(key) < 5:
        return None
    for candidate in popular:
        if abs(len(candidate) - len(key)) > 1 or len(candidate) < 5:
            continue
        if transposed(key, candidate) or distance(key, candidate, 1) == 1:
            return candidate
        stripped = re.sub(r"[-_.]", "", key)
        if stripped == re.sub(r"[-_.]", "", candidate) and key != candidate:
            return candidate
    return None


def source_kind(spec: str) -> str | None:
    value = spec.strip().lower()
    if value.startswith("http://"):
        return "insecure"
    prefixes = r"^(git\+|git://|github:|gitlab:|bitbucket:|https?://|ssh://|file:|link:|\.\.?/)"
    if re.match(prefixes, value):
        return "external"
    if re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", value) and not value.startswith(("@", "~", "^")):
        return "external"
    if " @ " in spec or re.search(r"@\s*(git\+|https?://|file:)", spec):
        return "insecure" if "http://" in value else "external"
    return None


def unpinned(spec: str, ecosystem: str) -> bool:
    value = spec.strip()
    if ecosystem == "npm":
        return value in ("*", "latest", "", "x")
    if ecosystem == "pypi":
        return value == ""
    return False


def evaluate(dep: Dep) -> list[Finding]:
    found: list[Finding] = []

    def add(rule, severity, title, hint, evidence=""):
        found.append(
            Finding(
                rule=rule,
                severity=severity,
                title=title,
                file=dep.file,
                line=dep.line,
                evidence=evidence or f"{dep.name} {dep.spec}".strip(),
                hint=hint,
            )
        )

    add(
        "dependency.added",
        Severity.LOW,
        f"New {dep.ecosystem} dependency {dep.name}",
        "Check that the package is needed and from the expected publisher",
    )
    similar = lookalike(dep.name, dep.ecosystem)
    if similar:
        add(
            "dependency.typosquat",
            Severity.HIGH,
            f"{dep.name} looks like {similar}",
            f"Confirm the package name. The popular package is {similar}",
        )
    kind = source_kind(dep.spec)
    if kind == "insecure":
        add(
            "dependency.insecure-source",
            Severity.HIGH,
            "Dependency fetched over plain HTTP",
            "Use a registry release or an https source pinned to a commit",
        )
    elif kind == "external":
        add(
            "dependency.external-source",
            Severity.MEDIUM,
            "Dependency does not come from the package registry",
            "Pin to a commit hash or publish the package to the registry",
        )
    if unpinned(dep.spec, dep.ecosystem):
        severity = Severity.MEDIUM if dep.ecosystem == "npm" else Severity.LOW
        add(
            "dependency.unpinned",
            severity,
            f"{dep.name} has no version constraint",
            "Pin a version range",
        )
    return found


def parse_requirement(text: str) -> tuple[str, str] | None:
    text = text.split(" #")[0].split(";")[0].strip()
    if not text or text.startswith(("-r", "-c", "--", "#")):
        return None
    if text.startswith(("-e ", "--editable")):
        text = text.split(None, 1)[1] if " " in text else ""
    if text.startswith(("git+", "http://", "https://", "file:")):
        egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", text)
        return (egg.group(1) if egg else text.rsplit("/", 1)[-1], text)
    match = REQ_RE.match(text)
    if not match:
        return None
    return match.group(1), match.group(3).strip()


def requirements(path: str, added) -> tuple[list[Dep], list[Finding]]:
    deps: list[Dep] = []
    extra: list[Finding] = []
    for line in added:
        stripped = line.text.strip()
        if re.match(r"^--(extra-)?index-url\b|^-i\s", stripped):
            extra.append(
                Finding(
                    rule="dependency.index-url",
                    severity=Severity.HIGH,
                    title="Custom package index configured",
                    file=path,
                    line=line.number,
                    evidence=stripped,
                    hint="A custom index enables dependency confusion attacks",
                )
            )
            continue
        parsed = parse_requirement(stripped)
        if parsed:
            deps.append(Dep("pypi", parsed[0], parsed[1], line.number, path))
    return deps, extra


def package_json(path: str, text: str, added) -> tuple[list[Dep], list[Finding]]:
    deps: list[Dep] = []
    extra: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return deps, [
            Finding(
                rule="dependency.unparsable",
                severity=Severity.MEDIUM,
                title="package.json could not be parsed",
                file=path,
                hint="Review the manifest manually",
            )
        ]
    if not isinstance(data, dict):
        return deps, extra
    table: dict[str, str] = {}
    for section in NPM_SECTIONS:
        values = data.get(section)
        if isinstance(values, dict):
            for key, value in values.items():
                table[str(key)] = str(value)
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    pair = re.compile(r'^\s*"([^"]+)"\s*:\s*"((?:[^"\\]|\\.)*)"')
    for line in added:
        match = pair.match(line.text)
        if not match:
            continue
        key = match.group(1)
        if key in INSTALL_SCRIPTS and key in scripts:
            extra.append(
                Finding(
                    rule="dependency.install-script",
                    severity=INSTALL_SCRIPTS[key],
                    title=f"npm {key} script added",
                    file=path,
                    line=line.number,
                    evidence=str(scripts[key])[:200],
                    hint="Install scripts run on every machine that installs the package",
                )
            )
        elif key in table and table[key] == json.loads(f'"{match.group(2)}"'):
            deps.append(Dep("npm", key, table[key], line.number, path))
    return deps, extra


def pyproject(path: str, text: str, added) -> tuple[list[Dep], list[Finding]]:
    deps: list[Dep] = []
    extra: list[Finding] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps, [
            Finding(
                rule="dependency.unparsable",
                severity=Severity.MEDIUM,
                title="pyproject.toml could not be parsed",
                file=path,
                hint="Review the manifest manually",
            )
        ]
    strings: set[str] = set()
    project = data.get("project", {}) if isinstance(data.get("project"), dict) else {}
    for item in project.get("dependencies", []) or []:
        strings.add(str(item))
    for group in (project.get("optional-dependencies") or {}).values():
        strings.update(str(item) for item in group)
    for group in (data.get("dependency-groups") or {}).values():
        strings.update(item for item in group if isinstance(item, str))
    strings.update(str(item) for item in (data.get("build-system", {}).get("requires") or []))
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    poetry_deps = dict(poetry.get("dependencies") or {})
    for group in (poetry.get("group") or {}).values():
        poetry_deps.update(group.get("dependencies") or {})
    quoted = re.compile(r'"([^"]+)"|\'([^\']+)\'')
    for line in added:
        for match in quoted.finditer(line.text):
            value = match.group(1) or match.group(2)
            if value in strings:
                parsed = parse_requirement(value)
                if parsed:
                    deps.append(Dep("pypi", parsed[0], parsed[1], line.number, path))
        key = re.match(r"^\s*([A-Za-z0-9._-]+)\s*=", line.text)
        if key and key.group(1) in poetry_deps and key.group(1).lower() != "python":
            spec = poetry_deps[key.group(1)]
            spec_text = spec if isinstance(spec, str) else json.dumps(spec)
            if isinstance(spec, dict) and any(k in spec for k in ("git", "url", "path")):
                spec_text = str(spec.get("git") or spec.get("url") or spec.get("path"))
                spec_text = ("git+" if "git" in spec else "") + spec_text
            deps.append(Dep("pypi", key.group(1), spec_text, line.number, path))
        if re.match(r"^\s*backend-path\s*=", line.text):
            extra.append(
                Finding(
                    rule="dependency.in-tree-backend",
                    severity=Severity.MEDIUM,
                    title="Build backend is loaded from the repository",
                    file=path,
                    line=line.number,
                    evidence=line.text.strip(),
                    hint="In-tree backends run arbitrary code at build time",
                )
            )
    return deps, extra


def cargo(path: str, text: str, added) -> tuple[list[Dep], list[Finding]]:
    deps: list[Dep] = []
    extra: list[Finding] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps, [
            Finding(
                rule="dependency.unparsable",
                severity=Severity.MEDIUM,
                title="Cargo.toml could not be parsed",
                file=path,
                hint="Review the manifest manually",
            )
        ]
    table: dict[str, object] = {}
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        table.update(data.get(section) or {})
    for target in (data.get("target") or {}).values():
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            table.update((target or {}).get(section) or {})
    for line in added:
        key = re.match(r"^\s*([A-Za-z0-9_-]+)\s*=", line.text)
        if key and key.group(1) in table:
            spec = table[key.group(1)]
            if isinstance(spec, dict):
                if "git" in spec:
                    spec_text = "git+" + str(spec["git"])
                elif "path" in spec:
                    spec_text = "file:" + str(spec["path"])
                else:
                    spec_text = str(spec.get("version", ""))
            else:
                spec_text = str(spec)
            deps.append(Dep("cargo", key.group(1), spec_text, line.number, path))
        if re.match(r"^\s*\[(patch|replace)\b", line.text):
            extra.append(
                Finding(
                    rule="dependency.override",
                    severity=Severity.MEDIUM,
                    title="Dependency override added",
                    file=path,
                    line=line.number,
                    evidence=line.text.strip(),
                    hint="Overrides can swap a trusted crate for another source",
                )
            )
    return deps, extra


def go_mod(path: str, added) -> tuple[list[Dep], list[Finding]]:
    deps: list[Dep] = []
    extra: list[Finding] = []
    for line in added:
        text = re.sub(r"^\s*require\s+", "", line.text.strip())
        if text.startswith("replace "):
            extra.append(
                Finding(
                    rule="dependency.override",
                    severity=Severity.MEDIUM,
                    title="Module replace directive added",
                    file=path,
                    line=line.number,
                    evidence=text,
                    hint="Replace directives redirect a module to another source",
                )
            )
            continue
        match = re.match(r"^([\w.\-/~]+\.[\w.\-/~]+)\s+(v[\w.\-+]+)", text)
        if match:
            deps.append(Dep("go", match.group(1), match.group(2), line.number, path))
    return deps, extra


@register("dependencies")
def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for file in ctx.files:
        if file.status == "deleted" or file.binary:
            continue
        name = file.path.rsplit("/", 1)[-1]
        deps: list[Dep] = []
        extra: list[Finding] = []
        text = None
        if name in ("package.json", "pyproject.toml", "Cargo.toml"):
            text = ctx.read(file.path)
            if text is None:
                findings.append(
                    Finding(
                        rule="dependency.unreadable",
                        severity=Severity.MEDIUM,
                        title=f"{name} could not be read for analysis",
                        file=file.path,
                        hint="Review the manifest manually",
                    )
                )
                continue
        if name == "package.json":
            deps, extra = package_json(file.path, text, file.added)
        elif name == "pyproject.toml":
            deps, extra = pyproject(file.path, text, file.added)
        elif name == "Cargo.toml":
            deps, extra = cargo(file.path, text, file.added)
        elif re.match(r"^requirements[\w.-]*\.(txt|in)$", name):
            deps, extra = requirements(file.path, file.added)
        elif name == "go.mod":
            deps, extra = go_mod(file.path, file.added)
        elif name in ("build.rs",) and file.status in ("added", "modified"):
            extra = [
                Finding(
                    rule="dependency.build-script",
                    severity=Severity.MEDIUM,
                    title="Rust build script changed",
                    file=file.path,
                    hint="build.rs runs arbitrary code during the build",
                )
            ]
        elif name == "setup.py":
            extra = [
                Finding(
                    rule="dependency.build-script",
                    severity=Severity.MEDIUM,
                    title="setup.py changed",
                    file=file.path,
                    line=line.number,
                    evidence=line.text.strip()[:200],
                    hint="setup.py runs arbitrary code when the package is installed",
                )
                for line in file.added
                if re.search(
                    r"cmdclass|subprocess|os\.system|urlopen|requests\.|exec\(|eval\(", line.text
                )
            ]
        for dep in deps:
            findings.extend(evaluate(dep))
        findings.extend(extra)
    return findings
