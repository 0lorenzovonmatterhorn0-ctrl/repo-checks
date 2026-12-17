# Python runtime requirements

The repo-checks engine and every Python-based composite action support Python
3.11 or newer. Runtime dependencies are limited to the Python standard library.

## Engine entry points

Importing `repo_checks` performs the version check before the engine runs. An
older interpreter exits with status 2 and a message that gives the required
floor and the detected version. The engine does not silently fall back to an
older runtime.

## Composite actions

Each Python composite action runs `tools/require_python.sh` before its bootstrap
or scanner. The preflight checks that `python3` exists, then imports the trusted
engine package under isolated mode. If Python is missing, it exits with status
2 and says that `python3` was not found. If it is older than 3.11, the engine's
version check reports the required floor and found version. No consumer checkout
is scanned before this preflight succeeds.

## Validation

The [Checks workflow](../.github/workflows/ci.yml) discovers tests under
`tests/security` on Python 3.11 and on the Ubuntu 24.04 runner's system
`python3`. Preflight logs the interpreter version on both legs. The runtime
unit tests cover the supported floor and clear refusal when Python is missing
or older than 3.11.

The separate [Layout workflow](../.github/workflows/layout.yml) runs
`python3 tools/check_repo_layout.py`, then discovers only `test_code_layout.py`
in `tests`. Neither workflow discovers other top-level Python test files.
To run the top-level suite locally, use `python3 -m unittest discover -s tests`.

The workflow's own Scorecard check still runs if an earlier gate fails after a
successful preflight, so that failure does not hide Scorecard diagnostics. If
preflight does not succeed, the workflow skips Scorecard rather than trying to
run Python. A successful Scorecard result does not clear an earlier failure:
the separate `engine` check still requires both Python matrix legs to pass.
