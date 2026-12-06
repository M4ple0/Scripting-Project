# Secure Code Review - Phase 2 prototype

A local code-security checker that combines rule-based and AST analysis with no external services,
so nothing you scan leaves your machine.

The command-line scanner reads source files, runs security rules, and produces text or JSON reports.

| Step | Command | What it does |
|------|---------|--------------|
| 1. Input | `python main.py read <paths>` | Takes files, folders, stdin or pasted code and shows how it was parsed |
| 2. Rules | `python main.py rules <paths>` | Runs the small rule scripts and reports findings with line, CWE, risk and fix |

## Quick start

```bash
python main.py read samples --chunks
python main.py rules samples/vulnerable_app.py
python main.py rules samples --min-severity high --format json
python main.py rules --list-rules

cat file.py | python main.py rules -   # stdin
python main.py rules --paste           # type/paste code, finish with a line saying END

```

Useful flags: `--language` (force the language), `--fail-on high` (exit status 1 if something at
or above that severity is found - handy for CI), `--format json`, `--output report.txt` (write the
report to a file), `--max-kb 500` (skip larger files; the default can also be set with the
`SECREVIEW_MAX_BYTES` environment variable). `--version` shows the version and Python version.
`--config policy.json` (rules only) loads the same options from a JSON file; see below.

Every text report ends with a **risk score** (findings weighted by severity: info 0, low 1,
medium 3, high 7, critical 10) and the average per input.

### Policy config file (`rules --config`)

A narrow, explicit policy file: a JSON object whose keys may only repeat existing `rules`
options. There is no implicit discovery (no default filename is read) and no policy
language - it just sets defaults for the flags below. Standard-library JSON only,
so it works on Python 3.8.

Allowed schema (all keys optional, underscores as shown):

| Key | Type | Meaning |
|-----|------|---------|
| `format` | `"text"` or `"json"` | same as `--format` |
| `min_severity` | one of `info, low, medium, high, critical` | same as `--min-severity` |
| `fail_on` | severity name or `null` | same as `--fail-on`; `null` means no gate |
| `no_color` | `true` or `false` (strict boolean) | same as `--no-color` |
| `max_kb` | positive number or numeric string, or `null` (booleans rejected; byte total must be finite and >= 1 byte) | same as `--max-kb` |
| `language` | e.g. `"python"`, or `null` | same as `--language`; `null` means auto-detect |

Example `policy.json`:

```json
{
  "format": "json",
  "min_severity": "high",
  "fail_on": "high",
  "no_color": true,
  "max_kb": 500,
  "language": null
}
```

```bash
python main.py rules samples/vulnerable_app.py --config policy.json
python main.py rules samples --config policy.json --format text   # CLI wins
```

Precedence: **explicit CLI flag > config file > built-in default**
(`text`/`info`/no gate/no color/auto-detect). The CLI is detected as explicit even
when it repeats the built-in default, so `--format text` beats `{"format": "json"}`.
Without `--config`, behaviour is unchanged.

Validation is full-file even when overridden: every key in `--config` is
validated before CLI overrides are applied, so an invalid value still exits
`2` without scanning even if the same option is also given on the CLI
(for example `{"format": "yaml"}` fails even with `--format json`).

One-way overrides: `--no-color` is a store-true flag, so the CLI can only
turn colour off, never back on — a config `{"no_color": true}` cannot be
cleared from the CLI; omit the flag to keep the config value. Similarly
`--fail-on` has no spelling for `null`, so a config gate such as
`{"fail_on": "high"}` cannot be cleared from the CLI; an explicit
`--fail-on <severity>` replaces the severity, while omitting it keeps the
config gate.

Errors (exit status 2, message on stderr starting with `error:`, never a
traceback): missing/unreadable file, malformed JSON, invalid UTF-8, top level
not an object, unknown keys (only the six above are allowed), wrong types
(`no_color` must be boolean, `max_kb` a positive number, etc.) and invalid
choices (unknown `format`/`min_severity`/`fail_on`/`language`). An explicitly
empty `--config ""` is an error and never silently bypasses the policy.

`max_kb` (numeric or string) is validated uniformly: booleans are rejected,
and the actual byte conversion (`value * 1024`) must be finite and at least
one byte. That rejects `0`, negatives, sub-byte values such as `0.0001` /
`"0.0001"`, non-numeric strings, `NaN`/`Infinity`, and extreme values (for
example a 2000-digit integer or `1e308`, which would overflow bytes) with a
clear `max_kb` error and no `OverflowError`/traceback.

`--output` never overwrites the policy file: if it names the same file as
`--config` (same path, symlink alias, or hardlink alias) the command exits
`2` without altering the config. The existing `--output`-is-an-input guard
is retained and covers requested inputs even when loading skips them
(for example `--max-kb` skips): both direct file arguments and existing
files inside requested directory trees (nested included) are protected via
same-pathname, symlink and hardlink comparison. A distinct new report path
— including a new file inside the input directory — still succeeds.
Ambiguous output/input paths fail closed with exit `2` and no destructive
write. Directory walks never follow symlinked directories. If a requested
tree cannot be fully enumerated (a listing error, or a symlinked directory
that is not descended into), any existing output path is conservatively
blocked regardless of location, because it could be an external hardlink
alias of an omitted nested file; new report paths and complete readable
trees are unaffected. Tradeoff: an unrelated pre-existing output combined
with such an incomplete tree is rejected.

Very large integers (for example a 5000-digit `max_kb`, which raises
`ValueError` past the 4300-digit limit) and deeply nested JSON (which raises
`RecursionError`) are reported as clear `config` errors with exit `2` and no
traceback, like all other config failures.

## How it is laid out

```
main.py                 command line entry point
core/
  input_handler.py      step 1: files / folders / stdin / paste, language detection, warnings
  chunker.py            splits code into review-sized chunks
  models.py, report.py  shared data types, text and JSON output
rules/
  engine.py             finds every rule script automatically and runs it
  base.py               Rule type, comment skipping, # nosec suppression
  hardcoded_secrets.py  passwords, API keys, tokens, private keys (+ entropy check)
  sql_injection.py      string-built SQL
  command_injection.py  shell commands built from variables
  unsafe_functions.py   eval/exec, pickle/yaml, banned C functions, XSS sinks, path traversal
  weak_crypto.py        MD5/SHA-1, DES/RC4/ECB, predictable randomness, old TLS
  insecure_config.py    debug mode, disabled TLS checks, wildcard CORS, loose permissions
  error_handling.py     bare/empty except, no timeouts, unchecked malloc, assert as a check
  ast_analysis.py       Python only: parses the code into a syntax tree and follows untrusted input
                        (input(), sys.argv, os.environ, Flask request data, route parameters) into
                        dangerous calls (shell, eval, SQL, file paths, pickle/yaml, URLs, templates)
samples/                deliberately vulnerable demo files and one safe file
```

### How the AST analysis works

`rules/ast_analysis.py` parses a Python file with the `ast` module and walks the tree in order.
It keeps a table of which variables hold **untrusted data** (a "taint") and follows that data through
assignments, f-strings, concatenation, `.format()`, loops, tuple unpacking and string methods.
`int()`, `float()`, `shlex.quote()`, `html.escape()` and similar calls clear the taint. A finding
is reported only when tainted data really reaches a dangerous call, and its message shows the flow,
for example `sys.argv (line 36) -> subprocess.run(shell=True)`.

It also summarises each function you define, so data passed to a helper that sends its argument
to a dangerous call (or returns it) is followed across function calls. Import aliases such as
`import subprocess as sp` are resolved, statements split over several lines are handled, and
`# nosec` still silences a line. Anything that does not parse as Python is skipped quietly.

### Adding a rule

Add a `Rule(...)` to an existing script, or drop a new `.py` file in `rules/` that defines
`NAME`, `DESCRIPTION`, `RULES` and `check(code)`. The engine picks it up automatically.
Each rule carries its severity, CWE id, an explanation of the risk and a recommended fix.
Append `# nosec` to a line to silence it deliberately.

### About CVEs

A CVE identifies a flaw in one specific product and version, so a pattern scanner cannot honestly
attach a CVE to "this line looks like SQL injection". Findings therefore carry a **CWE** (the weakness
class). Real CVE output belongs to dependency checking - comparing `requirements.txt` / `package.json`
versions against a vulnerability database such as OSV - which is a good Phase 3 addition.

## Limitations (read before trusting the output)

* The regex rules work **one line at a time**. A statement split over several lines can be missed, and
  data flow is not tracked, so `os.system(cmd)` is flagged even if `cmd` is safe. The AST analysis
  fixes this for Python (it only reports real flows), but the regex rules still run beside it, so
  expect some false positives and misses; this is a first layer, not a verdict.
* The AST analysis is Python only, works one file at a time, ignores values stored on `self`,
  and treats ordinary function parameters as trusted (only route parameters count as untrusted).
* Chunks are cut at blank lines, which suits short snippets better than long functions.

## Phase 3 ideas

Combine the rule and AST engines into a Textual dashboard, add dependency/CVE lookup,
configurable policy files for internal security standards, and more languages.
