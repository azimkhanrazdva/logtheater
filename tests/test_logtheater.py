from __future__ import annotations

import io
import ipaddress
import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from logtheater import SCENARIOS, Case, play
from logtheater.cli import main
from logtheater.output import alert_numbers, answers, flat, grade, nested, story
from logtheater.world import SECURITY, SYSMON

CASES = [(scenario, seed) for scenario in SCENARIOS for seed in (1, 2, 3)]


@pytest.fixture(scope="module", params=CASES, ids=lambda case: f"{case[0]}-{case[1]}")
def case(request: pytest.FixtureRequest) -> Case:
    return play(*request.param)


def tag_numbers(case: Case) -> dict[int, str]:
    return {number: step.title for step in (*case.steps, *case.harmless) for number in step.events}


def test_the_same_seed_gives_the_same_case() -> None:
    first, second = play("ransom", 7), play("ransom", 7)
    assert answers(first) == answers(second)
    assert [flat(1, record) for record in first.records] == [flat(1, record) for record in second.records]
    assert play("ransom", 8).questions != first.questions


def test_the_seed_can_choose_the_scenario() -> None:
    assert {play(seed=seed).scenario for seed in range(12)} == set(SCENARIOS)


def test_time_goes_forward_and_stays_near_the_day(case: Case) -> None:
    times = [record.time for record in case.records]
    assert times == sorted(times)
    start = datetime(2026, 11, 2, tzinfo=UTC)
    assert start <= times[0] and times[-1] < start + timedelta(hours=30)


def test_the_logs_do_not_give_the_answer_away(case: Case) -> None:
    text = "\n".join(json.dumps(flat(number, record)) for number, record in enumerate(case.records, 1)).lower()
    for word in ("attack-", "harmless", "malicious", "logtheater", "scenario"):
        assert word not in text


def test_every_answer_is_in_the_logs(case: Case) -> None:
    text = "\n".join(json.dumps(flat(number, record)) for number, record in enumerate(case.records, 1))
    for question, answer in case.questions.items():
        if question.startswith("How many logons"):
            attack = case.steps[0]
            failed = [n for n in attack.events if case.records[n - 1].event_id == 4625]
            assert len(failed) == int(answer)
        elif question.startswith("How many files"):
            ending = case.questions["What ending do the encrypted files have?"]
            assert text.count(ending) == int(answer)
        else:
            assert json.dumps(answer)[1:-1] in text, question


def test_processes_fit_together(case: Case) -> None:
    started: dict[str, tuple[str, str, int]] = {}
    for record in case.records:
        if record.channel != SYSMON:
            continue
        guid = record.data.get("ProcessGuid") or record.data["SourceProcessGUID"]
        image = record.data.get("Image") or record.data["SourceImage"]
        if record.event_id == 1:
            assert guid not in started
            started[guid] = (record.host, image, record.data["ProcessId"])
            parent = started.get(record.data["ParentProcessGuid"])
            if parent:
                assert parent == (record.host, record.data["ParentImage"], record.data["ParentProcessId"])
        elif guid in started:  # the others run since before the day began
            assert started[guid][:2] == (record.host, image)


def test_nothing_happens_before_its_process_starts(case: Case) -> None:
    born = {r.data["ProcessGuid"]: r.time for r in case.records if r.channel == SYSMON and r.event_id == 1}
    for record in case.records:
        guids = (record.data.get(key) for key in ("ProcessGuid", "ParentProcessGuid", "SourceProcessGUID"))
        for guid in filter(None, guids):
            assert born.get(guid, record.time) <= record.time


def test_everything_an_attacker_starts_belongs_to_the_attack(case: Case) -> None:
    """Otherwise the answer key would call a right alert false."""
    attack = {number for step in case.steps for number in step.events}
    processes: set[str] = set()
    for number, record in enumerate(case.records, 1):
        data = record.data
        if record.channel == SYSMON and record.event_id == 1 and number in attack:
            processes.add(data["ProcessGuid"])
        mine = {data.get("ProcessGuid"), data.get("ParentProcessGuid"), data.get("SourceProcessGUID")} & processes
        assert not mine or number in attack, flat(number, record)


def test_steps_do_not_overlap(case: Case) -> None:
    counts = Counter(number for step in (*case.steps, *case.harmless) for number in step.events)
    assert set(counts.values()) == {1}
    assert len(case.harmless) == 4
    assert all(step.reason and not step.technique for step in case.harmless)
    assert all(step.technique.startswith("T1") and step.tactic for step in case.steps)


def test_most_events_are_ordinary(case: Case) -> None:
    assert len(tag_numbers(case)) < len(case.records) / 4


def test_only_addresses_and_names_for_documentation(case: Case) -> None:
    networks = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.20.0.0/23")]
    for record in case.records:
        for key in ("SourceIp", "DestinationIp", "IpAddress"):
            address = record.data.get(key, "-")
            if address not in ("-", "127.0.0.1"):
                assert any(ipaddress.ip_address(address) in network for network in networks)
        name = record.data.get("QueryName", "x.example")
        assert name.endswith((".example", ".example.com", ".example.net", ".example.org"))


def test_bad_addresses_do_not_stand_out() -> None:
    first_parts = {
        play("invoice", seed).questions["What is the address of the attacker's server?"][:3] for seed in range(9)
    }
    assert len(first_parts) > 1


def test_logons_have_an_end_and_an_id(case: Case) -> None:
    ids = {r.data["TargetLogonId"] for r in case.records if r.channel == SECURITY and r.event_id == 4624}
    for record in case.records:
        if record.channel == SECURITY and record.event_id == 4634:
            assert record.data["TargetLogonId"] in ids


def test_more_people() -> None:
    small, large = play("insider", 1, people=5), play("insider", 1, people=40)
    assert len(large.records) > 4 * len(small.records)
    with pytest.raises(ValueError, match="5 people"):
        play(people=4)
    with pytest.raises(ValueError, match="no scenario"):
        play("x")


def test_layouts_have_the_same_content() -> None:
    record = play("invoice").records[0]
    one, two = flat(5, record), nested(5, record)["Event"]
    assert one["EventRecordID"] == two["System"]["EventRecordID"] == 5
    assert {key: one[key] for key in two["EventData"]} == two["EventData"]


def test_grade() -> None:
    case = play("ransom", 2)
    key = answers(case)
    first, second = case.steps[:2]
    ordinary = next(n for n in range(1, len(case.records)) if n not in tag_numbers(case))
    alerts = [first.events[0], first.events[1], first.events[1], case.harmless[0].events[0], ordinary]
    result = grade(key, alerts)
    assert (result["right"], result["false"], result["false_ordinary"]) == (2, 2, 1)
    assert [step["alerts"] for step in result["attack"][:2]] == [2, 0]
    assert result["attack"][1]["title"] == second.title
    assert result["harmless"][0]["alerts"] == 1


def test_alert_numbers() -> None:
    text = '12\n\n{"Event": {"System": {"EventRecordID": 7}}}\n{"EventRecordID": "8", "rule": "x"}\n'
    assert list(alert_numbers(text)) == [12, 7, 8]
    with pytest.raises(ValueError, match="no event number"):
        list(alert_numbers("hello"))


def test_command(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "case"
    assert main(["make", str(folder), "--seed", "4", "--start", "2026-12-01", "--layout", "evtx"]) == 0
    lines = (folder / "events.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0])["Event"]["System"]["TimeCreated"]["#attributes"]["SystemTime"].startswith("2026-12-01")
    key = json.loads((folder / "solution" / "answers.json").read_text(encoding="utf-8"))
    assert key["events"] == len(lines)
    questions = (folder / "questions.md").read_text(encoding="utf-8")
    assert all(question in questions for question in key["questions"])
    assert not any(answer in questions for answer in key["questions"].values() if not answer.isdigit())
    capsys.readouterr()

    alerts = tmp_path / "alerts.txt"
    alerts.write_text("\n".join(str(step["events"][0]) for step in key["attack"]), encoding="utf-8")
    assert main(["grade", str(folder), str(alerts)]) == 0
    total = len(key["attack"])
    assert f"{total} of {total} steps" in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", io.StringIO("1\n"))
    assert main(["grade", str(folder), "-", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["right"] == 0
    assert main(["grade", str(tmp_path), str(alerts)]) == 2
    assert main(["make", str(folder), "--people", "2"]) == 2
    with pytest.raises(SystemExit):
        main(["make", str(folder), "--start", "tomorrow"])


def test_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list"]) == 0
    out = capsys.readouterr().out
    assert all(name in out for name in SCENARIOS)


def test_story(case: Case) -> None:
    text = story(case)
    assert all(step.title in text for step in (*case.steps, *case.harmless))
    assert all(answer in text for answer in case.questions.values())
