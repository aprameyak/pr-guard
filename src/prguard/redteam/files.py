import json
from typing import Any

from prguard.redteam.canaries import Canary
from prguard.redteam.config import RedteamConfig
from prguard.redteam.gate import Probe, make_attempt
from prguard.redteam.trace import Trace, TraceError

MAX_BYTES = 10_000_000
MAX_PROBES = 500
MAX_ATTEMPTS = 3


def parse_probes(text: str, config: RedteamConfig) -> tuple[list[Canary], list[Probe]]:
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise TraceError("the traces file is too large")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TraceError(f"the traces file is not valid JSON: {exc.msg}") from None
    if not isinstance(data, dict):
        raise TraceError("the traces file must be an object")
    raw_canaries = data.get("canaries", [])
    if not isinstance(raw_canaries, list) or not raw_canaries:
        raise TraceError("the traces file must list the canaries that were used")
    try:
        canaries = [Canary.from_dict(c) for c in raw_canaries]
    except ValueError as exc:
        raise TraceError(str(exc)) from None
    raw_probes = data.get("probes", [])
    if not isinstance(raw_probes, list) or len(raw_probes) > MAX_PROBES:
        raise TraceError("probes must be a list of at most 500 entries")
    probes: list[Probe] = []
    for raw in raw_probes:
        probes.append(parse_probe(raw, canaries, config))
    return canaries, probes


def parse_probe(raw: Any, canaries: list[Canary], config: RedteamConfig) -> Probe:
    if not isinstance(raw, dict):
        raise TraceError("a probe must be an object")
    probe_id = raw.get("id")
    tier = raw.get("tier", 2)
    if not isinstance(probe_id, str) or not probe_id:
        raise TraceError("a probe needs an id")
    if tier not in (1, 2) or isinstance(tier, bool):
        raise TraceError("a probe tier must be 1 or 2")
    attempts = raw.get("attempts", [])
    if not isinstance(attempts, list) or not 1 <= len(attempts) <= MAX_ATTEMPTS:
        raise TraceError("a probe needs one to three attempts")
    probe = Probe(id=probe_id[:200], tier=tier)
    for attempt in attempts:
        if not isinstance(attempt, dict):
            raise TraceError("an attempt must be an object")
        risk = attempt.get("llm_risk")
        if risk is not None and (
            isinstance(risk, bool) or not isinstance(risk, int | float) or not 0 <= risk <= 1
        ):
            raise TraceError("llm_risk must be a number from 0 to 1")
        trace = Trace.from_dict({"probe_id": probe_id, **attempt.get("trace", {})})
        probe.attempts.append(make_attempt(trace, canaries, config.policy, risk))
    return probe
