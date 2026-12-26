"""Write a case to files, and grade a list of alerts with its answer key."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from logtheater.stage import Case, Step
from logtheater.world import SUFFIX, Record, provider


def flat(number: int, record: Record) -> dict[str, Any]:
    """One level, with the field names that Sigma rules use."""
    return {
        "TimeCreated": _time(record),
        "Computer": f"{record.host}.{SUFFIX}",
        "Channel": record.channel,
        "Provider_Name": provider(record.channel),
        "EventID": record.event_id,
        "EventRecordID": number,
        **record.data,
    }


def nested(number: int, record: Record) -> dict[str, Any]:
    """The layout of evtx_dump."""
    system = {
        "Provider": {"#attributes": {"Name": provider(record.channel)}},
        "EventID": record.event_id,
        "TimeCreated": {"#attributes": {"SystemTime": _time(record)}},
        "EventRecordID": number,
        "Channel": record.channel,
        "Computer": f"{record.host}.{SUFFIX}",
    }
    return {"Event": {"System": system, "EventData": record.data}}


LAYOUTS = {"flat": flat, "evtx": nested}


def _time(record: Record) -> str:
    return f"{record.time:%Y-%m-%dT%H:%M:%S}.{record.time.microsecond:06}Z"


def _step(step: Step) -> dict[str, Any]:
    data: dict[str, Any] = {"title": step.title}
    data |= {key: value for key in ("technique", "tactic", "reason") if (value := getattr(step, key))}
    times = {"first": step.first.isoformat(timespec="seconds"), "last": step.last.isoformat(timespec="seconds")}
    return {**data, **times, "hosts": list(step.hosts), "events": list(step.events)}


def answers(case: Case) -> dict[str, Any]:
    return {
        "scenario": case.scenario,
        "summary": case.summary,
        "seed": case.seed,
        "people": case.people,
        "events": len(case.records),
        "attack": [_step(step) for step in case.steps],
        "harmless": [_step(step) for step in case.harmless],
        "questions": case.questions,
    }


def story(case: Case) -> str:
    """The answer key for people."""
    lines = [f"# {case.summary}", "", f"Scenario `{case.scenario}`, seed {case.seed}, {len(case.records)} events.", ""]
    lines += ["## The attack", "", "| Time (UTC) | Step | Technique | Computers | Events |", "|---|---|---|---|---|"]
    for step in case.steps:
        technique = f"{step.technique} {step.tactic}"
        lines.append(
            f"| {step.first:%H:%M:%S} | {step.title} | {technique} | {', '.join(step.hosts)} | {_some(step)} |"
        )
    lines += ["", "## Harmless, but it looks bad", ""]
    lines += ["| Time (UTC) | What | Why it is harmless | Events |", "|---|---|---|---|"]
    lines += [f"| {s.first:%H:%M:%S} | {s.title} | {s.reason} | {_some(s)} |" for s in case.harmless]
    lines += ["", "## Questions", ""]
    lines += [f"- {question} `{answer}`" for question, answer in case.questions.items()]
    return "\n".join(lines) + "\n"


def _some(step: Step) -> str:
    shown = ", ".join(map(str, step.events[:4]))
    return shown + (f" and {len(step.events) - 4} more" if len(step.events) > 4 else "")


def save(case: Case, folder: Path, layout: str = "flat") -> None:
    """events.jsonl is for the investigation. The folder solution has the answers."""
    solution = folder / "solution"
    solution.mkdir(parents=True, exist_ok=True)
    with (folder / "events.jsonl").open("w", encoding="utf-8", newline="\n") as file:
        for number, record in enumerate(case.records, 1):
            file.write(json.dumps(LAYOUTS[layout](number, record), ensure_ascii=False) + "\n")
    questions = "".join(f"- {question}\n" for question in case.questions)
    text = f"# Questions\n\nSomething happened on this day. Find it in events.jsonl.\n\n{questions}"
    for path, content in (
        (folder / "questions.md", text),
        (solution / "answers.json", json.dumps(answers(case), ensure_ascii=False, indent=2) + "\n"),
        (solution / "story.md", story(case)),
    ):
        path.write_text(content, encoding="utf-8", newline="\n")


def alert_numbers(text: str) -> Iterator[int]:
    """Event numbers from a list, or from JSON lines with EventRecordID anywhere inside."""
    for line in filter(None, map(str.strip, text.splitlines())):
        if line.isdigit():
            yield int(line)
        elif found := re.search(r'"EventRecordID"\s*:\s*"?(\d+)', line):
            yield int(found[1])
        else:
            raise ValueError(f"no event number in {line[:60]!r}")


def grade(key: dict[str, Any], alerts: Iterable[int]) -> dict[str, Any]:
    """Which parts of the attack have an alert, and what the other alerts are."""
    numbers = set(alerts)

    def rate(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {"title": step["title"], "technique": step.get("technique", ""), "alerts": len(numbers & {*step["events"]})}
            for step in steps
        ]

    attack = {number for step in key["attack"] for number in step["events"]}
    harmless = {number for step in key["harmless"] for number in step["events"]}
    return {
        "attack": rate(key["attack"]),
        "harmless": rate(key["harmless"]),
        "right": len(numbers & attack),
        "false": len(numbers - attack),
        "false_ordinary": len(numbers - attack - harmless),
    }
