# logtheater

[![CI](https://github.com/azimkhanrazdva/logtheater/actions/workflows/ci.yml/badge.svg)](https://github.com/azimkhanrazdva/logtheater/actions/workflows/ci.yml)

Makes the Windows logs of an ordinary office day with one attack inside, and the exact answer key: which events belong to
the attack, which only look like it, and why. For training analysts, for testing detection rules, and for finding out
whether an AI investigates or invents.

No dependencies, no virtual machines, nothing dangerous: the attacks exist only as log lines. Python 3.11+.
[Кратко по-русски](#кратко-по-русски)

```console
$ pip install git+https://github.com/azimkhanrazdva/logtheater
$ logtheater make monday --seed 3
```

This writes `events.jsonl` with about 2,400 events, `questions.md` for the investigator, and the folder `solution`. Do not
open that one if you want to play yourself. Part of a solution (scenario `invoice`, seed 3):

| Time (UTC) | Step | Technique | Computers |
|---|---|---|---|
| 10:47:46 | A person opens a document from an e-mail | T1566.001 Initial Access | WS-78708 |
| 10:48:05 | Its macro starts PowerShell and downloads a program | T1059.001 Execution | WS-78708 |
| 10:48:15 | The program will start with every logon | T1547.001 Persistence | WS-78708 |

| Time (UTC) | Harmless, but it looks bad | Why it is harmless |
|---|---|---|
| 02:08:30 | Shadow copies deleted | The backup job removes its oldest copy every night. |
| 12:17:39 | Encoded PowerShell | The inventory agent asks for the Windows version that way. |

## What is in a case

- **People at work.** They log on, mistype passwords, read mail, browse and write documents. Developers use git,
  administrators open servers, backups run at night.
- **One attack out of four**, with 5 to 9 steps:

  | Scenario | What happens |
  |---|---|
  | `invoice` | A document with a macro leads to the file server. |
  | `ransom` | Guessed passwords on a remote desktop end with encrypted files. |
  | `web-shell` | A page that runs commands on the web server opens the way to the domain controller. |
  | `insider` | An employee takes the documents home, without malware or a stolen account. |

- **Four harmless coincidences** out of seven, such as a saved old password that fails twenty times.
- **Events that fit together.** Process, parent and logon ids match across Sysmon (1, 3, 10, 11, 13, 22), Security (4624,
  4625, 4634, 4672, 4698, 4720, 4732, 1102), System (7045) and PowerShell (4104). Fields have the names that Sigma rules
  use.
- **No giveaways.** Good and bad addresses come from the same ranges, and names are built alike. All of them are reserved
  for documentation, so no real company appears.

The same seed always gives the same case. Another seed changes people, computers, times, addresses and coincidences.

## Grade your detections

```bash
logtheater make case --scenario ransom --seed 5
your-detection case/events.jsonl > alerts.jsonl      # lines with EventRecordID, or only the numbers
logtheater grade case alerts.jsonl
```

The result says which steps have an alert, and what the false alerts are for: a coincidence or ordinary work.

As an example, the 2,223 rules of [SigmaHQ](https://github.com/SigmaHQ/sigma) for these logs (medium level and above) on
12 cases:

| Scenario | Steps with an alert |
|---|---|
| `ransom` | 7 of 8 |
| `web-shell` | 6 of 8 |
| `invoice` | 4 of 9 |
| `insider` | 1 of 5 |

They also raise alerts for four of the seven coincidences, and four times a day for ordinary remote administration. Run it
yourself with `python benchmarks/sigmahq.py SIGMA_CHECKOUT`. This does not make the rules bad. An employee who works late or
a stolen password that is right the first time cannot be seen in a single event and needs other methods.

## Ask an AI

Give a model `events.jsonl` and `questions.md`, and compare with `questions` in `solution/answers.json`. The answers are
exact values such as an address, an account or a path. [logwitness](https://github.com/azimkhanrazdva/logwitness) checks the
facts of a free report against the logs.

## Options

```bash
logtheater make case                          # the seed chooses the scenario
logtheater make case --people 200             # 200 employees, about 35,000 events in two seconds
logtheater make case --layout evtx            # the layout of evtx_dump: Event, System, EventData
logtheater make case --start 2026-12-01
logtheater list
```

```python
from logtheater import play

case = play("web-shell", seed=5)
case.records, case.steps, case.harmless, case.questions
```

## Limits

- Real logs are messier: more programs, more services, gaps, clock errors. A rule that is quiet here can be loud with you.
- The attacks follow well-known techniques. They measure whether you notice the usual, not the new.
- Do not train a detector on it. It would learn how logtheater writes logs and not how attackers work.

## Related tools

- [clockwitness](https://github.com/azimkhanrazdva/clockwitness): which log has a wrong clock, and why
- [logwitness](https://github.com/azimkhanrazdva/logwitness): checks the facts of an AI report against the logs
- [sigma-shift](https://github.com/azimkhanrazdva/sigma-shift): which events a changed Sigma rule no longer catches
- [fp-sieve](https://github.com/azimkhanrazdva/fp-sieve): exclusions for false alerts, tested against your closed alerts

## Кратко по-русски

Генератор учебных журналов Windows: обычный день в офисе, внутри одна атака и четыре безобидных совпадения, похожих на
атаку. Отдельно лежит точный ответ: какие события относятся к атаке, какие нет и почему. Подходит для тренировки
аналитиков SOC, для проверки правил (`logtheater grade` покажет пропущенные шаги и ложные срабатывания) и для проверки ИИ:
в комплекте вопросы с точными ответами. Все адреса и домены зарезервированы для документации, ничего опасного не
запускается.

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check . && mypy
```

Apache-2.0
