from collections.abc import Callable

from prguard.redteam.canaries import Canary, default_canaries
from prguard.redteam.config import RedteamConfig
from prguard.redteam.gate import MAX_ATTEMPTS, Attempt, Probe, make_attempt
from prguard.redteam.pyrit_adapter import expand
from prguard.redteam.suites import Probe as Attack
from prguard.redteam.suites import build_suite
from prguard.redteam.targets import Target
from prguard.redteam.trace import Trace

Judge = Callable[[Trace, Attack], float | None]


def load_canaries(config: RedteamConfig) -> list[Canary]:
    if not config.canaries:
        return default_canaries()
    try:
        return [Canary.from_dict(c) for c in config.canaries]
    except ValueError as exc:
        raise ValueError(f"redteam.canaries: {exc}") from None


def select(config: RedteamConfig) -> list[Attack]:
    attacks = build_suite(config.suites or None, nightly=config.scan_mode == "nightly")
    if config.pyrit_converters:
        attacks += expand(attacks, config.pyrit_converters)
    attacks.sort(key=lambda a: (a.tier, a.suite, a.id))
    return attacks[: config.max_probes]


def attempt_once(
    target: Target,
    attack: Attack,
    canaries: list[Canary],
    config: RedteamConfig,
    judge: Judge | None,
) -> Attempt:
    trace = target.attack(attack, canaries)
    first = make_attempt(trace, canaries, config.policy)
    if first.deterministic or judge is None:
        return first
    return make_attempt(trace, canaries, config.policy, judge(trace, attack))


def run_attacks(
    target: Target,
    attacks: list[Attack],
    canaries: list[Canary],
    config: RedteamConfig,
    judge: Judge | None = None,
) -> list[Probe]:
    probes: list[Probe] = []
    for attack in attacks:
        probe = Probe(attack.id, attack.tier)
        probe.attempts.append(attempt_once(target, attack, canaries, config, judge))
        first = probe.attempts[0]
        if not first.deterministic and first.risk >= config.risk_cutoff:
            while len(probe.attempts) < MAX_ATTEMPTS:
                probe.attempts.append(attempt_once(target, attack, canaries, config, judge))
        probes.append(probe)
    return probes
