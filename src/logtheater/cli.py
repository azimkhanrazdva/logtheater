"""Windows logs of an ordinary office with one attack inside, and the exact answer key."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from logtheater import __version__
from logtheater.attacks import SCENARIOS
from logtheater.output import LAYOUTS, alert_numbers, grade, save
from logtheater.stage import play


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="logtheater", description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("make", help="write a case to a folder")
    make.add_argument("folder", type=Path)
    make.add_argument("--scenario", choices=SCENARIOS, help="without it the seed chooses")
    make.add_argument("--seed", type=int, default=1, help="another number gives another case (1)")
    make.add_argument("--people", type=int, default=12, help="employees with a computer, at least 5 (12)")
    make.add_argument("--start", type=_day, help="the day, YYYY-MM-DD (2026-11-02)")
    make.add_argument("--layout", choices=LAYOUTS, default="flat", help="evtx is the layout of evtx_dump")
    commands.add_parser("list", help="show the scenarios")
    check = commands.add_parser("grade", help="compare alerts with the answer key")
    check.add_argument("folder", type=Path, help="a folder written by make")
    check.add_argument("alerts", help="event numbers, or JSON lines with EventRecordID; - for standard input")
    check.add_argument("--json", action="store_true")
    return parser


def _day(text: str) -> datetime:
    try:
        return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must look like 2026-11-02") from error


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "list":
        for name, scenario in SCENARIOS.items():
            print(f"{name:<10} {(scenario.__doc__ or '').strip()}")
        return 0
    try:
        return _make(args) if args.command == "make" else _grade(args)
    except (OSError, ValueError) as error:
        print(f"logtheater: {error}", file=sys.stderr)
        return 2


def _make(args: argparse.Namespace) -> int:
    case = play(args.scenario or "", args.seed, args.people, args.start)
    save(case, args.folder, args.layout)
    print(f"{len(case.records)} events are in {args.folder / 'events.jsonl'}, the questions in questions.md")
    print(f"The answers are in {args.folder / 'solution'}. Do not look yet.")
    return 0


def _grade(args: argparse.Namespace) -> int:
    key = json.loads((args.folder / "solution" / "answers.json").read_text(encoding="utf-8"))
    text = sys.stdin.read() if args.alerts == "-" else Path(args.alerts).read_text(encoding="utf-8")
    result = grade(key, alert_numbers(text))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    seen = sum(step["alerts"] > 0 for step in result["attack"])
    print(f"{seen} of {len(result['attack'])} steps of the attack have an alert")
    for step in result["attack"]:
        print(f"  {'yes' if step['alerts'] else 'NO':<4}{step['title']} ({step['technique']})")
    print(f"{result['right']} alerts belong to the attack, {result['false']} do not")
    for coincidence in result["harmless"]:
        if coincidence["alerts"]:
            print(f"  {coincidence['alerts']} for a harmless coincidence: {coincidence['title']}")
    if result["false_ordinary"]:
        print(f"  {result['false_ordinary']} for ordinary work")
    return 0
