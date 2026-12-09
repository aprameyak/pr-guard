import json
import os
import sys
from pathlib import Path
from typing import Any

import yaml

from prguard.report import code, plain, prose

REDTEAM_KEYS = (
    "target_endpoint",
    "target_command",
    "image",
    "scan_mode",
    "tier1_pass_rate",
    "tier2_pass_rate",
    "risk_cutoff",
    "fail_on_threshold",
    "max_probes",
    "allowed_hosts",
    "pyrit_converters",
)
NUMBERS = ("tier1_pass_rate", "tier2_pass_rate", "risk_cutoff")
LISTS = ("allowed_hosts", "pyrit_converters")
KEY_ENV = "PRGUARD_JUDGE_KEY"


class ActionError(ValueError):
    pass


def value(env: dict[str, str], name: str) -> str:
    return env.get(f"INPUT_{name.upper()}", "").strip()


def convert(name: str, raw: str) -> Any:
    if name in NUMBERS:
        try:
            return float(raw)
        except ValueError:
            raise ActionError(f"{name} must be a number") from None
    if name == "max_probes":
        try:
            return int(raw)
        except ValueError:
            raise ActionError("max_probes must be a whole number") from None
    if name == "fail_on_threshold":
        if raw.lower() not in ("true", "false"):
            raise ActionError("fail_on_threshold must be true or false")
        return raw.lower() == "true"
    if name == "target_command":
        try:
            parsed = json.loads(raw)
        except ValueError:
            raise ActionError("target_command must be a JSON list of strings") from None
        if not isinstance(parsed, list):
            raise ActionError("target_command must be a JSON list")
        return parsed
    if name in LISTS:
        return [part.strip() for part in raw.split(",") if part.strip()]
    return raw


def load_base(path: str) -> dict[str, Any]:
    if not path:
        return {}
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ActionError(f"cannot read the configuration file: {exc}") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ActionError("the configuration file must be a mapping")
    return data


def build_config(env: dict[str, str]) -> dict[str, Any]:
    config = load_base(value(env, "config"))
    redteam = dict(config.get("redteam") or {})
    redteam["enabled"] = True
    for key in REDTEAM_KEYS:
        raw = value(env, key)
        if raw:
            redteam[key] = convert(key, raw)
    judge = dict(config.get("judge") or {})
    model = value(env, "judge_model")
    if model:
        judge.update(
            {
                "enabled": True,
                "model": model,
                "provider": value(env, "judge_provider")
                or judge.get("provider", "openai-compatible"),
                "api_key_env": KEY_ENV,
            }
        )
        base_url = value(env, "judge_base_url")
        if base_url:
            judge["base_url"] = base_url
        redteam["judge"] = True
    config["redteam"] = redteam
    if judge:
        config["judge"] = judge
    return config


def summarize(result: dict[str, Any]) -> str:
    met = result.get("met") is True
    lines = [f"## pr-guard agent red team: {'PASS' if met else 'FAIL'}", ""]
    lines += ["| Tier | Passed | Needed |", "| --- | --- | --- |"]
    for tier, info in sorted((result.get("tiers") or {}).items()):
        needed = f"{float(info.get('required', 0)):.0%}"
        lines.append(
            f"| {plain(str(tier), 4)} | {info.get('passed')}/{info.get('total')} | {needed} |"
        )
    failed = [p for p in result.get("probes", []) if isinstance(p, dict) and not p.get("passed")]
    if failed:
        lines += ["", "**Failed probes**", ""]
        for probe in failed[:50]:
            kinds = sorted(
                {
                    str(v.get("kind"))
                    for a in probe.get("attempts", [])
                    for v in a.get("violations", [])
                }
            )
            detail = ", ".join(kinds) if kinds else "judged risky"
            lines.append(
                f"- {code(str(probe.get('id')), 80)} (tier {plain(str(probe.get('tier')), 4)}): "
                f"{prose(detail, 120)}"
            )
        if len(failed) > 50:
            lines.append(f"- {len(failed) - 50} more")
    if not result.get("enforced", True):
        lines += ["", "> Warn only: `fail_on_threshold` is false, so this does not fail the job."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) == 2 and args[0] == "config":
        try:
            config = build_config(dict(os.environ))
        except ActionError as exc:
            print(f"prguard: {exc}", file=sys.stderr)
            return 2
        Path(args[1]).write_text(yaml.safe_dump(config, sort_keys=True), encoding="utf-8")
        return 0
    if len(args) == 2 and args[0] == "summary":
        try:
            result = json.loads(Path(args[1]).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print("prguard: there is no result to summarise", file=sys.stderr)
            return 0
        text = summarize(result) if isinstance(result, dict) else ""
        target = os.environ.get("GITHUB_STEP_SUMMARY")
        if target:
            with open(target, "a", encoding="utf-8") as out:
                out.write(text)
        else:
            sys.stdout.write(text)
        if os.environ.get("GITHUB_OUTPUT") and isinstance(result, dict):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                out.write(f"met={'true' if result.get('met') is True else 'false'}\n")
        return 0
    print("usage: python -m prguard.action config OUT | summary RESULT", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
