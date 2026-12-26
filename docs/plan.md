# Plan

**Goal:** logs with a known truth, so that a detection rule, an analyst or an AI can be graded.

- [x] **1. World** (`world.py`): computers, people, sessions and processes with ids that fit together.
- [x] **2. Office** (`office.py`): an ordinary day, and seven harmless coincidences that look bad.
- [x] **3. Attacks** (`attacks.py`): four stories. Every event gets the step it belongs to.
- [x] **4. Answer key** (`stage.py`, `output.py`): steps, coincidences, questions with exact answers, grading.
- [x] **5. Measurement** (`benchmarks/sigmahq.py`): what the public Sigma rules see.

The tests check what makes a case fair: ids match, nothing happens before its process starts, everything that an attacker
starts is in the answer key, and no label reaches the logs.

## Later

- Linux and cloud logs.
- Several days, so that rare and usual can be compared.
- An attack that runs at the same time as a harmless coincidence on the same computer.
