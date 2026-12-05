# CovSeeker

**Offline Python code-quality scorer — find where your tests are weak before a bug does.**

CovSeeker runs your project's own `unittest` suite under a line tracer, measures real line coverage per file, checks how strong the tests themselves are (assertion counts, test-to-code ratio, hollow tests that import nothing), scans the code with 13 numbered security rules, and combines everything into one **0–100 score with a grade (A–F)** plus a worst-first file list that tells you exactly where to improve first.

Everything is **fully offline and free**: Python 3.10+ standard library only — no `pip install`, no API keys, no network calls, no paid scoring service.

- **Real line coverage** — your tests actually run (in a subprocess, traced with `sys.settrace`); files no test touches score 0 and are flagged
- **Test-quality signals** — assertions per test, test-to-code ratio, and *hollow* test files that import nothing from the project
- **13 numbered security rules (CS-001 … CS-013)** — AST-based, each with severity, file:line location and plain-words evidence
- **One score, three parts** — coverage 50%, test quality 25%, security 25%; per-file scores worst-first
- **CI-friendly** — text or JSON report, exit codes `0` pass / `1` below threshold / `2` usage error, `--fail-on` and `--min-score` gates
- **Zero dependencies** — standard library only

## Upstream

CovSeeker is an independent upgrade inspired by the public concept of **[supercorp-ai/supercov](https://github.com/supercorp-ai/supercov)** (MIT License) — a coverage/mutation/security scorer for coding agents. Supercov's scoring depends on a paid API key; CovSeeker keeps the "score where the tests are weak" idea and rewrites it from scratch as a dependency-free, fully offline Python tool. **No upstream code is copied** — every rule, the coverage engine and the scoring math here are original. Mutation testing is **not** included (see Known limits).

## Quick start (step by step)

You need: Python 3.10 or newer. Nothing else — no `pip install`, no API key.

**Step 1 — Download the tool**

```bash
git clone https://github.com/CyberBoy50/CovSeeker.git
cd CovSeeker
```

**Step 2 — Check it runs**

```bash
python3 -m covseeker --version
```

You should see:

```
CovSeeker 1.0.0
```

**Step 3 — Run the included example**

```bash
python3 -m covseeker scan examples/good_project
```

You should see (first lines):

```
CovSeeker — code quality report
Project: .../examples/good_project

Overall score: 97.1 / 100   Grade: A
  Coverage:      100.0  (line coverage 100.0%)
  Test quality:   88.3
  Security:      100.0  (0 finding(s))
```

Try `examples/weak_project` too — it scores 5.8, grade F, so you can see what a bad report looks like.

**Step 4 — Run it on your own project**

```bash
python3 -m covseeker scan ./my_project
```

Full command list: see [Usage](#usage) below. All 13 rules: `python3 -m covseeker rules`.

## Install

CovSeeker needs only Python 3.10 or newer:

```bash
git clone https://github.com/CyberBoy50/CovSeeker.git
cd CovSeeker
python3 -m covseeker --version
```

Optionally install the `covseeker` command:

```bash
pip install .
covseeker --version
```

## Usage

```bash
# Scan a project directory (runs its unittest suite for coverage)
python3 -m covseeker scan ./my_project

# Scan a single file
python3 -m covseeker scan my_project/app.py

# Machine-readable JSON report
python3 -m covseeker scan ./my_project --format json --output report.json

# CI gate: fail below a score, or on medium+ security findings
python3 -m covseeker scan ./my_project --min-score 80 --fail-on medium

# Run only specific security rules, or skip noisy ones
python3 -m covseeker scan ./my_project --rules CS-001,CS-005
python3 -m covseeker scan ./my_project --exclude-rules CS-006,CS-007

# Security + test-quality only, without running the project's tests
python3 -m covseeker scan ./my_project --skip-tests

# List all 13 rules
python3 -m covseeker rules
```

Exit codes: `0` = pass, `1` = a security finding at/above `--fail-on` (default `high`) **or** overall score below `--min-score` (default `0`), `2` = usage or file error. Use `--fail-on none` to disable the severity gate.

Test discovery: files named `test_*.py` or `*_test.py`, plus any `.py` under a `tests/` directory. The project root (and `src/`, if present) is put on `sys.path`, so plain `import mymodule` works in tests. A project with **no tests** is reported plainly — coverage 0 for every file — instead of crashing.

### Example

Two ready-made examples live in [`examples/`](examples/). Real output, measured by running the tool:

```bash
$ python3 -m covseeker scan examples/good_project
Overall score: 97.1 / 100   Grade: A
  Coverage:      100.0  (line coverage 100.0%)
  Test quality:   88.3
  Security:      100.0  (0 finding(s))

Tests: 8 run, 8 passed, 0 failed, 0 errors (1 test file(s), test-to-code ratio 1.52)
```

```bash
$ python3 -m covseeker scan examples/weak_project
Overall score: 5.8 / 100   Grade: F
  Coverage:        0.0  (line coverage 0.0%)
  Test quality:    0.0
  Security:       23.0  (5 finding(s))

  [CS-005] Hardcoded secret — severity: high
    Location: app.py:11
    Evidence: 'API_KEY' is assigned a hardcoded string literal (sk***ba); load secrets from the environment instead
  [CS-001] eval() use — severity: critical
    Location: app.py:15
  [CS-004] subprocess with shell=True — severity: high
    Location: app.py:19
  [CS-009] SQL built by string formatting — severity: high
    Location: app.py:24
  [CS-006] Bare except — severity: medium
    Location: app.py:32
```

The weak example has no tests at all, so coverage and test quality are 0 and the five security findings pull the security score to 23.0 — overall **5.8, grade F**, exit code `1`.

## Rules

| Rule | Severity | Detects |
|------|----------|---------|
| CS-001 | critical | `eval()` calls |
| CS-002 | critical | `exec()` calls |
| CS-003 | critical | `pickle.load` / `pickle.loads` (aliases resolved) |
| CS-004 | high | `subprocess.*` with `shell=True` |
| CS-005 | high | Hardcoded secret: password/secret/api_key/token assigned a string literal (placeholders and env lookups ignored; values masked in reports) |
| CS-006 | medium | Bare `except:` with no exception type |
| CS-007 | medium | `assert` used for validation in non-test code (stripped under `python -O`) |
| CS-008 | medium | `random` module used to build tokens/secrets/OTPs (use `secrets`) |
| CS-009 | high | SQL passed to `execute()` built by `%`, `.format()`, f-string or concatenation |
| CS-010 | medium | Weak hashes `hashlib.md5` / `hashlib.sha1` |
| CS-011 | high | `yaml.load()` without `Loader=SafeLoader` |
| CS-012 | high | `os.system` / `os.popen` |
| CS-013 | medium | TLS verification disabled (`verify=False`) in an HTTP call |

## How the score works

**Overall = 50% coverage + 25% test quality + 25% security**, graded A (≥90), B (≥80), C (≥70), D (≥60), F (<60).

- **Coverage** is the project's line coverage: executable lines (from the bytecode line table) that the traced test run actually executed. A file with no tests covering it contributes 0.
- **Test quality** blends three signals: test-to-code ratio (full marks at 0.5 lines of test per line of code), assertions per test method (full marks at 3), and the share of test files that import the project (hollow files drag this down).
- **Security** starts at 100 and loses points per finding: critical −25, high −15, medium −7, low −3, floored at 0.
- **Per-file score** is that file's coverage minus its own security penalties; files are listed worst-first so the weakest spot is at the top.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

**110 tests, all passing.** The suite covers every rule (positive and negative cases, import aliases, secret masking), the scoring math (grade boundaries, penalties, weights), coverage computation on fixture projects (covered lines, missed branches, failing tests, broken test files), scanner orchestration (hollow-test detection, worst-first ordering, single-file scans) and the CLI (exit codes, JSON output, rule filters, `--min-score` / `--fail-on` gates). All secrets in tests and examples are synthetic.

## AUTHORISED USE ONLY

CovSeeker is a defensive quality tool for code **you own or have written permission to review** — your own projects, your team's repositories, or a client's codebase under an agreed security review. Scanning **runs the project's test suite**, so only scan code you trust to execute. Do not use it to probe other people's code without permission. If a scan finds real secrets (CS-005), treat them as compromised: rotate them, don't just delete the line.

## Known limits (honest list)

- **Line coverage only, no branch coverage.** A line counts as covered if it executed once; an `if` whose `else` path never ran can still look fully covered line-wise when both branches share lines.
- **Mutation testing is NOT included.** CovSeeker measures whether tests *run* the code and how many assertions they make; it does not mutate code to prove the tests would catch a changed behaviour. (That is the upstream concept's territory — deliberately left out to stay dependency-free and fast.)
- **Python only, unittest discovery only.** pytest-style test functions without `unittest.TestCase` are counted in test-quality signals but are not executed for coverage; non-Python files are ignored.
- **Security rules are pattern-based (AST).** They catch known-dangerous shapes, not data flow: `eval` reached through a variable alias, secrets assembled at runtime, or SQL built across several statements can be missed, and safe uses (e.g. `pickle` on your own signed data) still fire — read the evidence line and judge.
- **Coverage reflects one traced run.** Tests that are skipped, flaky, or dependent on environment/network will under-report; a failing test still contributes the lines it reached before failing. Test runs are capped by `--timeout` (default 120s).
- **Executable-line counting is bytecode-based.** Multi-line expressions count once per bytecode line entry, so percentages can differ slightly from coverage.py's statement analysis.
- **Score weights are a judgement call.** 50/25/25 and the penalty table are documented above so you can interpret (or gate on) the parts separately with `--min-score` and `--fail-on`.

## Project layout

```text
covseeker/
├── covseeker/
│   ├── __main__.py      # python -m covseeker
│   ├── cli.py           # argument parsing, exit codes
│   ├── rules.py         # the 13 numbered rules (CS-001 … CS-013), AST-based
│   ├── coverage.py      # executable lines + subprocess test-run orchestration
│   ├── runner.py        # traced unittest runner (runs in a subprocess)
│   ├── scanner.py       # project discovery, test-quality signals, orchestration
│   ├── scoring.py       # score + grade math
│   ├── report.py        # text + JSON reports
│   └── models.py        # Finding / FileReport / ScanResult dataclasses
├── tests/               # 110 unittest tests
└── examples/
    ├── good_project/    # tested module — scores 97.1 (A)
    └── weak_project/    # eval + secret + shell=True, no tests — scores 5.8 (F)
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 CyberBoy50.

Upstream concept: [supercorp-ai/supercov](https://github.com/supercorp-ai/supercov) (MIT). CovSeeker is an original reimplementation with an offline, zero-dependency design; it is not affiliated with Supercorp.
