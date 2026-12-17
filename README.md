# repo-checks

Pinned, local checks for repositories. Initial scope: a shared offline Scorecard
regression engine and its existing synthetic test vectors. It does not replace
OpenSSF Scorecard, SAST, privacy review or language-specific tests.

Status: implementation pilot, not deployed to consumers. Engine configuration and
baselines remain local to each consumer. No credentials or network needed.

## Python runtime

The engine and every Python composite action require Python 3.11 or newer. The
engine rejects an older interpreter before scanning; actions also stop with a
clear message if `python3` is missing. CI runs the full synthetic checks on
Python 3.11 and the Ubuntu 24.04 runner's system `python3`, and prints the
selected interpreter version. See [runtime requirements and failure behavior](docs/PYTHON_RUNTIME.md).

```sh
python3 -m unittest discover -s tests/security -v
```

From this repository's root, run Scorecard with the same baseline as CI:

```sh
python3 src/repo_checks/scorecard.py --baseline docs/scorecard-baseline.json
```

To check another checkout, pass `--root /path/to/consumer`. Scorecard defaults to
`.github/scorecard-baseline.json` under that root. If the checkout's existing
baseline is elsewhere, pass it with `--baseline`; relative baseline paths are
resolved under `--root`. If the selected file is absent, Scorecard uses an
empty baseline.

The initial engine preserves the source behavior for shadow comparison. Its
legacy CLI prints finding evidence, so the future consumer action must call a
value-free wrapper, never use `--inventory` or echo arbitrary findings in public
CI. No action/workflow consumer rollout is included in the bootstrap.

See [design](docs/DESIGN.md) and [contributing](CONTRIBUTING.md).

## Privacy gate pilot

`python3 -I tools/privacy_scan.py --root /path/to/checkout` runs a bounded,
offline, counts-only tracked-text pattern check. CI runs it on this repository.
It does not certify privacy or inspect binary/PDF/image contents. Consumer rollout
requires a separately reviewed pinned action and shadow pilot, not copy-pasted
inline grep. See [scope, limits and exit codes](docs/PRIVACY_SCAN.md).

The [isolated privacy action](docs/PRIVACY_ACTION.md) is the consumer boundary.
Pin the reviewed action commit, retain existing guards during the first shadow
pilot, and do not treat mocked/local tests as real consumer proof.


## Authenticated name guard (staged)

The [HMAC name guard](docs/PRIVATE_NAME_GUARD.md) accepts an authenticated keyed
policy and uses deterministic public work caps and a two-pass matcher. This is a
synthetic-only implementation stage. The reusable workflow pins the landed
HMAC scanner and explicitly forwards the protected policy and key. No actual
policy conversion or consumer rollout is included. Run the generated-corpus end-to-end measurement with:

```sh
python3 -I tools/benchmark_bounded_name_scan.py
```

## Secret-only controlled output and text gate

The [secret-output APIs and blocking text action](docs/SECRET_OUTPUT.md) provide
bounded block/redact helpers and a dedicated token-only check. They do not
intercept hosted transcripts or mail automatically. Coverage requires explicit
integration before each controlled output. Binary and unknown/encoded token
formats remain outside the text-only recognition scope. Existing privacy/name
checks are separate; no consumer settings are changed by this implementation.

## Local sensitive-data gate

Use the offline committed-diff scanner and optional local pre-push hook before
merging synthetic-data work. See [local sensitive scan](docs/SENSITIVE_SCAN.md)
for scope, failure handling, deterministic local HMAC pseudonyms and limitations.
No real data or pseudonymization key belongs in hosted CI.

## Accessibility standard and CI action

Use the [a11y engineering standard](docs/ACCESSIBILITY_STANDARD.md) for new code
and maintenance. Every repository requires [ACCESSIBILITY.md](ACCESSIBILITY.md).
The `actions/a11y` composite action runs locked axe-core/Playwright against a
local synthetic preview in Chromium and WebKit at desktop/mobile widths.
Violations and tool errors fail CI; reports contain counts and rule IDs only.
Manual testing, dynamic UI states, native OS testing and SI 5568 national changes
remain outside this automated gate. No compliance certification is claimed.

### Browser installer verification

CI also exercises the default installer on a non-container Ubuntu runner,
using a synthetic localhost page. Offline shell-contract tests verify that
unknown runtime inputs stop before installing tools, and that preinstalled
mode still checks both browser engines without downloading them.

### Pinned browser runtime

The default `browser-runtime: install` still installs Chromium/WebKit and their
system dependencies. To avoid an apt mirror dependency, a caller may set
`browser-runtime: preinstalled` in a reviewed, digest-pinned Playwright container
matching `actions/a11y/package-lock.json`. The offline Python contract test rejects image-tag, lockfile and package version drift, as well as a missing digest. Digest updates still require the full synthetic browser matrix. The regression workflow shows the
current image pin. Both modes launch and render in both engines before scanning;
missing browsers, libraries or bad renders fail closed. No browser cache or
skipped axe check is involved. Update the image digest and lockfile together
and run the full synthetic positive/negative matrix. Containers run trusted
synthetic previews only; they do not provide a network-isolation or conformance
claim. See https://playwright.dev/docs/docker for runtime maintenance.

## Review findings evidence gate

[Rule, limits, manifest and pinned rollout](docs/REVIEW_FINDINGS.md) describe the bounded read-only declaration/path validator. It does not prove test semantics or discover unlinked findings. Independent review and consumer adoption remain required.
