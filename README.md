# Secure Code Review - Phase 2 prototype

A local code-security checker that combines rule-based and AST analysis with no external services,
so nothing you scan leaves your machine.

The command-line scanner reads source files, runs security rules, and produces text or JSON reports.

| Step | Command | What it does |
|------|---------|--------------|
| 0. Menu | `python main.py` (or `python main.py menu`) | Launches the interactive Script Kitty terminal menu with startup cat animation |
| 1. Input | `python main.py read <paths>` | Takes files, folders, stdin or pasted code and shows how it was parsed |
| 2. Rules | `python main.py rules <paths>` | Runs the small rule scripts and reports findings with line, CWE, risk and fix |

## Quick start

```bash
python main.py                        # interactive Script Kitty menu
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

In the interactive menu's **Scan file or folder** prompt, type for example
`samples --config policy.json --format text`. The policy is explicitly chosen
per scan; it is never discovered automatically or applied to pasted code.
Explicit scan flags override the policy, which overrides menu settings. The
viewer shows the policy, effective settings, and (when `fail_on` is set) a
PASS, FAIL, or INCOMPLETE gate based on unfiltered findings and scan/analysis
completeness. The gate is informational: the menu's exit status is not a CI
verdict; use the `rules` CLI for that. `--no-color` disables report colors,
not the menu's terminal controls and artwork. Both `--output` and the viewer's
`s` save protect requested inputs and the policy file using the same alias and
incomplete-traversal checks as the CLI; choose a separate report path. When the
menu gate is active, both save methods include its status and threshold in text
or as a `policy_gate` object in JSON. With no readable inputs, gated saves record
INCOMPLETE; without a gate, the menu visibly rejects `--output`. For partial
scans, both save methods mark the report INCOMPLETE and include warnings, even
without a gate. In JSON these appear as `scan_status` and `warnings`; complete
no-gate reports are unchanged. CLI reports retain their existing schema.
The scan prompt accepts either `--config policy.json` or `--config=policy.json`
(and likewise for other value-taking scan flags). Quote paths containing spaces,
for example `--config="my policies/policy.json"`.

Every text report ends with a **risk score** (findings weighted by severity: info 0, low 1,
medium 3, high 7, critical 10) and the average per input.

Exit precedence for `rules` (first match wins): `2` usage/config/output-guard/no-input/
incomplete-scan-with-gate beats `1` fail_on threshold on a complete scan beats `0` clean.
`--min-severity` only filters the displayed report (text/JSON, stdout/`--output` file alike);
`--fail-on` always evaluates **all unfiltered** findings, so a hidden severity still exits `1`
when the scan is complete (for example `--min-severity critical --fail-on high` exits `1`
on a high finding while showing zero findings). That hidden-gate `1` also prints a
concise `note: ... hidden by min-severity ...` explanation on stderr; stdout/JSON is
unchanged for machine consumers.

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
traceback): missing/unreadable file, malformed JSON, duplicate keys (any nesting
level; never silent last-wins), invalid UTF-8, top level
not an object, unknown keys (only the six above are allowed), wrong types
(`no_color` must be boolean, `max_kb` a positive number, etc.) and invalid
choices (unknown `format`/`min_severity`/`fail_on`/`language`). An explicitly
empty `--config ""` is an error and never silently bypasses the policy.

Incomplete scans and `--fail-on`: the loader tracks completeness as structured
status (`LoadResult.incomplete`, not warning-text matching) and the rules engine
tracks analysis completeness separately (`analyze_many_with_status`, not
warning-text matching). A scan is incomplete when a requested path is
missing/unreadable, a requested file is skipped as oversized/binary/empty, a
requested directory walk cannot be fully enumerated (listing error or a
symlinked subdirectory that is not descended into), an in-scope dangling
symlink encountered during a directory walk, a requested directory
yields no supported source files at all, or analysis itself was partial (a
rule `check` raised, or a rule script was skipped as unimportable/contract-
invalid) -- even alongside clean readable files. When `fail_on` is
configured (`--config`) or explicitly specified (`--fail-on`), an incomplete scan still
writes/prints the (filtered) report where appropriate but exits `2` with an
`error: incomplete scan ... fail_on=...` explanation on stderr, because no gate verdict
is safe. The successful Latin-1 fallback (`not valid UTF-8, read as Latin-1`) still scans
its content and stays complete. With no configured/explicit `fail_on`, partial scans keep
their historical behaviour (warnings + report + exit `0`).

File-scope notes: during directory walks only files with supported extensions
(`.py`, `.js`/`.jsx`/`.mjs`, `.ts`/`.tsx`, `.c`/`.h`, `.cpp`/`.cc`/`.cxx`/`.hpp`,
`.php`, `.java`, `.go`, `.rb`, `.sh`, `.rs`) are scanned; files with other extensions
are intentionally ignored (no warning, and on their own they do not mark the
scan incomplete), except dangling symlinks, which warn and mark the scan
incomplete regardless of extension. Dangling links whose names match hidden
or excluded directories are ignored. A direct file path argument is scanned irrespective of
extension (it goes through the same size/binary/empty checks, not the
extension filter). Hidden directories (dotted names such as `.git`) and build /
dependency directories (`node_modules`, `__pycache__`, `venv`, `env`, `dist`,
`build`, `site-packages`) are intentionally excluded from directory walks by
design (no warning, scan stays complete). Symlinked subdirectories are a
different case: they are never followed (no cycles), but each one not
descended into is reported as a warning and marks the scan incomplete, because
linked files were not scanned. A clean (`0`) or threshold (`1`) gate therefore
attests only scanned content and cannot attest skipped excluded directories
or unscanned symlink targets.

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
write. Directory walks never follow symlinked directories (so no cycles). If a requested
tree cannot be fully enumerated (a listing error, or a symlinked directory
that is not descended into), the scan itself warns and marks itself incomplete
(see above: a gated scan then exits `2`), and any existing output path is conservatively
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
main.py                 command line entry point (launches interactive menu when run with no args)
ui/
  kitty_art.py          UTF-8 half-block pixel-art tuxedo cat, yarn animation, and banner
  menu.py               interactive terminal menu, startup loading animation, scrollable viewer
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
