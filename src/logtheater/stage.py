"""Play one scenario: a day in the office, the attack, and the answer key."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import UTC, datetime

from logtheater.attacks import SCENARIOS, Plot
from logtheater.office import open_office, work
from logtheater.world import Record, World


@dataclass(frozen=True)
class Step:
    """A part of the attack, or a harmless coincidence that looks like one."""

    title: str
    events: tuple[int, ...]
    """Numbers of the events, as in EventRecordID."""
    first: datetime
    last: datetime
    hosts: tuple[str, ...]
    technique: str = ""
    tactic: str = ""
    reason: str = ""
    """Why it is harmless."""


@dataclass(frozen=True)
class Case:
    scenario: str
    summary: str
    seed: int
    people: int
    records: tuple[Record, ...]
    """In the order of time. The number of the first one is 1."""
    steps: tuple[Step, ...]
    harmless: tuple[Step, ...]
    questions: dict[str, str]


def play(scenario: str = "", seed: int = 1, people: int = 12, start: datetime | None = None) -> Case:
    """Make a case. The same arguments give the same case. Without a scenario the seed chooses one."""
    if people < 5:
        raise ValueError("there must be at least 5 people")
    if scenario and scenario not in SCENARIOS:
        raise ValueError(f"there is no scenario {scenario!r}")
    scenario = scenario or random.Random(seed).choice(list(SCENARIOS))  # noqa: S311
    world = World(seed, start or datetime(2026, 11, 2, tzinfo=UTC))
    office = open_office(world, people)
    work(office)
    plot = Plot(office)
    SCENARIOS[scenario](plot)
    records = tuple(sorted(world.records, key=lambda record: (record.time, record.order)))
    found: dict[str, list[int]] = {}
    for number, record in enumerate(records, 1):
        if record.tag:
            found.setdefault(record.tag, []).append(number)

    def step(tag: str, title: str, technique: str = "", tactic: str = "", reason: str = "") -> Step:
        numbers = found[tag]
        own = [records[number - 1] for number in numbers]
        hosts = tuple(dict.fromkeys(record.host for record in own))
        return Step(title, tuple(numbers), own[0].time, own[-1].time, hosts, technique, tactic, reason)

    steps = [step(move.tag, move.title, move.technique, move.tactic) for move in plot.moves]
    harmless = [step(tag, title, reason=reason) for tag, title, reason in office.lookalikes]
    return Case(
        scenario,
        (SCENARIOS[scenario].__doc__ or "").strip(),
        seed,
        people,
        records,
        tuple(sorted(steps, key=lambda step: step.first)),
        tuple(sorted(harmless, key=lambda step: step.first)),
        plot.facts,
    )
