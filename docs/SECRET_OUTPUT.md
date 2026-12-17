# Secret-only output and repository guard

Tracked in [design issue 37](https://github.com/reihlinstinct/repo-checks/issues/37).
This is a format-based safety layer, not proof that output contains no secrets.
It recognizes GitHub classic/fine-grained tokens, Slack token patterns, AWS
access-key IDs and supported PEM private-key headers. Arbitrary passwords,
unknown formats, encoded/split credentials and binary data are outside scope.
No provider calls or paid services are used.

## Controlled output API

Import from `repo_checks.secret_output`:

- `contains_secret(text)` validates a bounded string and returns a boolean.
- `protect_text(text, redact=False)` returns clean text unchanged or raises the
  value-free `SecretOutputError`. Explicit `redact=True` replaces recognized
  tokens and entire supported PEM blocks with `[REDACTED_SECRET]`. An unterminated
  PEM block consumes the remainder of the text. Block mode is the default.
- `protect_json(value, redact=False)` returns a checked copy of a JSON value,
  checking string keys and values. It refuses cycles, non-JSON types, nonfinite
  floats, depth over 64, excessive size and key collisions after redaction.

Each text/serialized JSON value is limited to 2 MiB of strict UTF-8. All values
are validated before a result is returned. A `SecretOutputError` has no
message or arguments, and the guard does not chain internally caught
exceptions to it. Callers must not catch a refusal and fall back to printing
or sending the original.

```python
from repo_checks.secret_output import protect_text

# Apply BEFORE a controlled producer writes, saves or sends this value.
checked = protect_text(message)
send_to_destination(checked)
```

The module does not intercept logging libraries, email transport or transcript
storage automatically. A call site is covered only after the producer actually
calls this boundary and tests prove no bypass. A formatter that logs its original
exception/message before this API is not protected. This document makes no
claim about downstream adoption or hosted output.

## Bounded stdin CLI

`python3 -I tools/secret_output.py` reads at most 2 MiB plus one byte from stdin,
checks the full text, and emits it only when clean. A match or any invalid input
emits no payload and returns 2 with a constant stderr diagnostic. It does not
print input, token values or paths. `--redact` explicitly selects replacement
mode; successful output exits 0. There are no file/network arguments.

Buffer output privately before passing it to this CLI. Piping a command through
it does not protect an upstream stderr, independent logs, terminal echo or
transcript capture of the command before the pipe. It is not a transparent
streaming log sanitizer. A broken output pipe produces the same fixed refusal;
no fallback writes the original text.

## Blocking tracked-text action

`actions/secrets` invokes trusted isolated source using Python `-I`. Pass an
absolute `checkout-root` within `GITHUB_WORKSPACE`, separate from the action.
Pin a reviewed landed commit. Never use `continue-on-error` for this action.
The CLI equivalent is `python3 -I tools/secret_scan.py --root /path/to/checkout`.

The shared secure reader applies the existing 20000-path, 4 MiB inventory,
2 MiB/file and 32 MiB total raw limits. Symlinks, nonregular index entries,
submodules, missing/changed files and inventory errors fail. Text is Git-tracked
strict UTF-8 without NUL. Invalid UTF-8 and NUL-bearing files are explicitly not
scanned by this text-only lane, but their bytes still consume the limits. This
means a token embedded in binary, an image or a NUL-bearing file is not certified.
The name scanner's separate fail-closed all-file policy is unchanged.

Recognized token/private-key findings return exit 1; errors return 2. Other
privacy categories do not affect this lane. Output is exactly `schema_version`
(1) and `status` (`pass`, `findings`, `error`), with no counts, paths or excerpts.
All files continue validation after a finding; no candidate code is executed.
Inventory is checked again before completion. The 30-second alarm is a backstop.
The ordinary privacy scanner imports the same secret regex, preventing drift.

The shared repository runs this blocking check in CI. Consumer adoption is a
separate pinned rollout, preserving existing checks. A failing check is not a
branch-required protection until separately configured. No settings change,
consumer migration, secret rotation or actual credential use occurs in this PR.
Already exposed credentials must be revoked/rotated independently.

## Verification

Synthetic tests assemble dummy values, never real credentials. They cover each
recognized family, Unicode context, multiple matches, whole/unterminated PEM
redaction, JSON keys/values/collisions/depth/types, no original mutation, bounded
input, invalid UTF-8, malformed arguments, broken pipes, constant diagnostics,
CLI block/redact/pass, failure after a partial checked write, scanner
findings/errors, candidate-import isolation, shared-pattern identity and the
explicitly limited binary scope.

Run `python3 -m unittest discover -s tests/security -v`. No token is sent to a
provider to validate a test. Outputs and artifacts must never contain fixture
values except deliberately assembled synthetic source.

### Hosted composite smoke

The [synthetic workflow](../.github/workflows/secrets-action-smoke.yml) calls
`actions/secrets` at one immutable reviewed SHA. It creates three separate fake
Git trees without a checkout action, token input, or job permissions. A runner-
owned recorder delegates to the real Python interpreter without changing argv
or status. The final step requires the raw outcomes and codes to agree (clean 0,
finding 1, input error 2), stdout to match each fixed record byte for byte,
stderr to be empty, and the candidate import marker to be absent. It fails on
missing observations and does not print or upload captured output. Expected
failures are tolerated only in the synthetic harness, never in consumers.

```mermaid
flowchart LR
    F[Three fake Git trees] --> A[Pinned secrets composite]
    A --> R[Runner-owned Python recorder]
    A --> O[Raw step outcomes]
    R --> V[Blocking verification: codes, output and isolation]
    O --> V
```

## Call-site inventory and no-bypass evidence

Inventory scope: this repository's tracked `src/`, `tools/`, `actions/` and
`.github/workflows/`, reviewed for `protect_text`, `protect_json`, `SECRET` and
secret CLI invocations. No consumer-repository output integration is included.

| Producer / entrypoint | Boundary and actual sink | Evidence / limit |
| --- | --- | --- |
| `tools/secret_output.py` | Isolated bootstrap calls `secret_output.main`; the full stdin buffer passes `protect_text` before any stdout bytes | CLI tests assert empty stdout on rejection, fixed stderr, explicit redaction, literal 2 MiB + 1 refusal, bounded read and broken pipe; upstream stderr/logging is outside this boundary |
| `protect_json` API | Total serialized size is checked before copying; every string key/value passes `protect_text` | Tests reject many small strings exceeding total 2 MiB before the first copied string, nesting/type errors and collisions; no production caller exists here |
| `tools/secret_scan.py` and CI `engine` | Isolated bootstrap calls `secret_scan.main`; fixed JSON result only | Tests pin the non-advisory `if: always()` CI invocation, reject candidate imports and inventory mutation, assert alarm(30) and alarm(0) on pass/error/timeout |
| `actions/secrets/bootstrap.py` | Isolated trusted bootstrap calls the same scanner | Synthetic bootstrap tests and a hosted smoke through the pinned composite; no real consumer checkout |
| `src/repo_checks/privacy.py` | Shared `SECRET` regex is used for classification, not output sanitization | Pattern-identity tests prevent regex drift; this is not an output call-site migration |

There are zero migrated application log, transcript, file-save or mail-send
producers. APIs alone do not cover those sinks. Each future producer needs a
separate inventory of every write path and failure-path tests proving it cannot
fall back to the unchecked original. Hosted output remains outside this code.

Additional limits: supported PEM headers are only PRIVATE, RSA, EC and OPENSSH.
ENCRYPTED, DSA, PGP and headerless key bodies are not recognized.
Split-across-writes, encoded, unknown and binary values remain outside the claim.

## Threat model and unsupported output

[Issue #45](https://github.com/reihlinstinct/repo-checks/issues/45) describes
this boundary, not a new detector. The caller controls a producer and its sink
and can withhold a complete, bounded message before anything sends, saves or
prints it. Some inputs may accidentally contain a recognized credential. The
trust assumption is that the producer uses the checked result on every path,
including retries and error handling, and that no earlier sink saw the original.
The guard cannot enforce those assumptions for a caller.

- **One message, one decision.** The text CLI can accept input with no recognized match, block a
  recognized match, or return checked replacements when redaction was selected.
  Rejected input causes no stdout write. If the sink fails after a successful
  partial write, a prefix of the already checked result can have reached it; the
  CLI does not replay the original or make delivery atomic.
- **Representation limits.** Do not rely on this guard to inspect arbitrary
  binary data, encoded representations, unknown credential formats, or an entire
  message when only separate writes were checked. The tracked-file text scan has
  its own input rules and fixed statuses; a pass is not a finding-free assertion
  about skipped formats. Neither lane replaces the separate name or binary
  privacy checks.
- **Sink limits.** Earlier logs, independent stderr, exception capture, hosted
  transcripts, platform logs, mail and other sinks not wired through an audited
  call site are outside evidence for this guard. An in-process API and the pinned
  synthetic composite smoke are not proof about those sinks.

For a future controlled producer, first avoid collecting or emitting sensitive
values at all. If the producer must emit free text, inventory each sink and its
error/retry paths; buffer one complete bounded message privately, validate it,
then emit only the checked result. Prefer an allowlisted structured projection
for a producer with a known schema. Support for another format would need its
own bounded format-specific parser, explicit handling of parse failures, and a
separate threat model and review. Do not guess formats or enable broad automatic
decoding. Before claiming wider coverage, prove the new path with inert fixtures
and tests for acceptance, refusal, side effects and no fallback. No format,
detector, caller, pin or privacy policy changes are included here.

### Guard refusal boundary

[Issue #44](https://github.com/reihlinstinct/repo-checks/issues/44) changes only
how internal validation exceptions are discarded. When validation catches an
exception, it finishes the handler before raising a fresh `SecretOutputError`,
so the original exception and its context are not attached to the refusal.
Text and JSON validation still fail closed. The CLI still emits only its fixed
stderr diagnostic and exit code 2 if validation refuses the input.

```mermaid
flowchart LR
    A[Validate input] -->|Accepted| B[Return checked result]
    A -->|Internal exception| C[Exit exception handler without retaining it]
    C --> D[Raise a fresh refusal]
    D --> E[CLI: fixed stderr only; exit 2]
```

This is not memory erasure. A traceback can still reference frames with input
in their locals, and Python can attach an exception already being handled by the
caller. Do not serialize raw exception objects or capture their frame locals.
This guard does not change caller-owned copies or hosted output.
