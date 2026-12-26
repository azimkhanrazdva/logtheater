"""Run the Windows rules of SigmaHQ over many cases and grade the alerts.

pip install git+https://github.com/azimkhanrazdva/sigma-shift      reads and evaluates the rules
python benchmarks/sigmahq.py SIGMA_CHECKOUT [CASES]
"""

from __future__ import annotations

import sys
from collections import Counter, defaultdict
from multiprocessing import Pool
from pathlib import Path

from sigma_shift import Rule, RuleError, read_rules
from sigma_shift.logic import holds

from logtheater import SCENARIOS, play
from logtheater.output import answers, flat, grade
from logtheater.world import POWERSHELL, SECURITY, SYSMON, SYSTEM

SOURCES = {
    "category process_creation": (SYSMON, 1),
    "category network_connection": (SYSMON, 3),
    "category file_event": (SYSMON, 11),
    "category process_access": (SYSMON, 10),
    "category registry_set": (SYSMON, 13),
    "category registry_event": (SYSMON, 13),
    "category dns_query": (SYSMON, 22),
    "category ps_script": (POWERSHELL, 4104),
    "service security": (SECURITY, None),
    "service system": (SYSTEM, None),
}
LEVELS = ("medium", "high", "critical")


def load(root: Path) -> dict[tuple[str, int | None], list[Rule]]:
    rules = defaultdict(list)
    for folder in ("rules", "rules-emerging-threats"):
        for path in sorted((root / folder).rglob("*.yml")):
            try:
                found = list(read_rules(path.read_text(encoding="utf-8"), path.name))
            except RuleError:
                continue
            for rule in found:
                product, _, source = rule.logsource.partition(", ")
                if product == "product windows" and source in SOURCES and rule.level in LEVELS:
                    rules[SOURCES[source]].append(rule)
    return rules


def run(job: tuple[Path, str, int]) -> tuple[str, dict[str, object], dict[str, set[str]]]:
    root, scenario, seed = job
    rules = load(root)
    case = play(scenario, seed)
    parts = {number: step.title for step in (*case.steps, *case.harmless) for number in step.events}
    alerts, names = set(), defaultdict(set)
    for number, record in enumerate(case.records, 1):
        event = {name: str(value) for name, value in flat(number, record).items()}
        for rule in (*rules[record.channel, record.event_id], *rules[record.channel, None]):
            if holds(rule.detection, event):
                alerts.add(number)
                names[parts.get(number, "ordinary work")].add(f"{rule.level} {rule.title}")
    return scenario, grade(answers(case), alerts), names


def main() -> None:
    root, cases = Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 3
    print(sum(map(len, load(root).values())), "rules")
    jobs = [(root, scenario, seed) for scenario in SCENARIOS for seed in range(1, cases + 1)]
    seen: dict[str, Counter[str]] = defaultdict(Counter)
    totals: Counter[str] = Counter()
    names = defaultdict(set)
    with Pool(4) as pool:
        for scenario, result, found in pool.imap_unordered(run, jobs):
            for step in result["attack"]:
                seen[scenario][step["title"]] += step["alerts"] > 0
            for step in result["harmless"]:
                totals[f"{step['title']}: cases"] += 1
                totals[f"{step['title']}: with alerts"] += step["alerts"] > 0
            totals["ordinary"] += result["false_ordinary"]
            for part, rules in found.items():
                names[part] |= rules
    for scenario, steps in sorted(seen.items()):
        print(f"\n{scenario}")
        for title, count in steps.items():
            print(f"  {count}/{cases}  {title}: {', '.join(sorted(names[title])[:3])}")
    print("\nfalse alerts")
    for title in sorted({name.rsplit(":", 1)[0] for name in totals if ":" in name}):
        rules = ", ".join(sorted(names[title])[:3])
        print(f"  {totals[f'{title}: with alerts']}/{totals[f'{title}: cases']}  {title}: {rules}")
    rules = ", ".join(sorted(names["ordinary work"])[:5])
    print(f"  {totals['ordinary'] / len(jobs):.1f} for each day of ordinary work: {rules}")


if __name__ == "__main__":
    main()
