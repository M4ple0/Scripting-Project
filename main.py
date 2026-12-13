#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import os
import sys

from core.chunker import chunk_code
from core.input_handler import EXTENSION_LANGUAGES, MAX_BYTES_ENV_VAR, MAX_FILE_BYTES, load_inputs
from core.models import SEVERITIES, SEVERITY_RANK
from core.report import format_json, format_text

VERSION = "2.0"
MINIMUM_PYTHON = (3, 8)

# Narrow policy configuration: the --config file may only repeat existing
# `rules` options (no new policy language, no implicit discovery). Keys use the
# argparse dest names (underscores, e.g. "min_severity", "max_kb").
CONFIG_ALLOWED_KEYS = {"format", "min_severity", "fail_on", "no_color", "max_kb", "language"}
# Built-in defaults used when neither the CLI nor the config sets a value.
# They match the historical CLI defaults so absent --config preserves behaviour.
CONFIG_DEFAULTS = {
    "format": "text",
    "min_severity": "info",
    "fail_on": None,
    "no_color": False,
    "max_kb": None,
    "language": None,
}
# Valid --language values (same list the CLI advertises).
ALLOWED_LANGUAGES = sorted(set(EXTENSION_LANGUAGES.values()))


class ConfigError(ValueError):
    """A --config file problem with a human-readable message."""


class _DuplicateKeyError(ValueError):
    """Internal: a JSON object contained the same key twice."""


def _no_duplicate_object(pairs: list) -> dict:
    """object_pairs_hook that rejects duplicate keys at any nesting level.

    The stdlib json module silently keeps the last value on duplicates;
    for a security policy that would hide user mistakes, so raise instead.
    Called for every JSON object (top level and nested).
    """
    obj: dict = {}
    for key, value in pairs:
        if key in obj:
            raise _DuplicateKeyError("duplicate key %r" % (key,))
        obj[key] = value
    return obj


def load_policy_config(path: str) -> dict:
    """Load and validate a JSON policy file for the `rules` command.

    Uses only the standard-library json module (Python 3.8 compatible).
    Raises ConfigError with a clear message for: missing/unreadable files,
    malformed JSON, duplicate keys (any level), invalid UTF-8, a non-object
    top level, unknown keys, wrong types and invalid choices. Returns the
    validated dict (JSON null becomes None).
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle, object_pairs_hook=_no_duplicate_object)
    except FileNotFoundError:
        raise ConfigError("config file not found: %r" % (path,))
    except IsADirectoryError:
        raise ConfigError("config path is a directory, not a file: %r" % (path,))
    except OSError as exc:
        raise ConfigError("cannot read config file %r (%s)" % (path, exc.strerror or exc))
    except UnicodeDecodeError as exc:
        raise ConfigError("config file %r is not valid UTF-8: %s" % (path, exc))
    except UnicodeError as exc:
        raise ConfigError("config file %r is not valid UTF-8: %s" % (path, exc))
    except _DuplicateKeyError as exc:
        raise ConfigError(
            "config file %r has duplicate key(s): %s (keys must be unique; "
            "duplicates are rejected, never last-wins)" % (path, exc)
        )
    except json.JSONDecodeError as exc:
        raise ConfigError("config file %r is not valid JSON: %s" % (path, exc))
    except ValueError as exc:
        # Python 3.11+ raises ValueError for >4300-digit integers (int max
        # str digits limit) and for embedded null bytes; surface as config
        # error with exit 2 and no traceback.
        raise ConfigError(
            "config file %r is not valid JSON or contains an unsupported value: %s"
            % (path, exc)
        )
    except RecursionError:
        raise ConfigError(
            "config file %r is too deeply nested to parse safely" % (path,)
        )

    if not isinstance(raw, dict):
        raise ConfigError(
            "config file %r must contain a JSON object (got %s)" % (path, type(raw).__name__)
        )

    unknown = sorted(k for k in raw if k not in CONFIG_ALLOWED_KEYS)
    if unknown:
        raise ConfigError(
            "config file %r has unknown key(s): %s (allowed: %s)"
            % (path, ", ".join(unknown), ", ".join(sorted(CONFIG_ALLOWED_KEYS)))
        )

    checked: dict = {}
    for key, value in raw.items():
        if key == "format":
            # Must be one of the CLI --format choices.
            if not isinstance(value, str) or value not in ("text", "json"):
                raise ConfigError(
                    "config file %r: 'format' must be one of text, json (got %r)" % (path, value)
                )
            checked[key] = value
        elif key == "min_severity":
            # Must be one of the known severity names.
            if not isinstance(value, str) or value not in SEVERITIES:
                raise ConfigError(
                    "config file %r: 'min_severity' must be one of %s (got %r)"
                    % (path, ", ".join(SEVERITIES), value)
                )
            checked[key] = value
        elif key == "fail_on":
            # Optional gate: null means "no gate", otherwise a severity name.
            if value is None:
                checked[key] = None
            elif not isinstance(value, str) or value not in SEVERITIES:
                raise ConfigError(
                    "config file %r: 'fail_on' must be one of %s or null (got %r)"
                    % (path, ", ".join(SEVERITIES), value)
                )
            else:
                checked[key] = value
        elif key == "no_color":
            # Strict bool check: type() excludes int 0/1, since bool subclasses int.
            if type(value) is not bool:
                raise ConfigError(
                    "config file %r: 'no_color' must be a boolean true/false (got %r)"
                    % (path, value)
                )
            checked[key] = value
        elif key == "max_kb":
            # Optional size cap: null means "use default"; otherwise a positive
            # number (int/float) or a numeric string like the CLI accepts.
            # Unified rule for both forms: the actual byte conversion must be
            # finite and at least one byte. Bool is rejected explicitly since
            # bool subclasses int.
            if value is None:
                checked[key] = None
            elif type(value) is bool:
                raise ConfigError(
                    "config file %r: 'max_kb' must be a positive number (got %r)" % (path, value)
                )
            elif isinstance(value, (int, float)):
                try:
                    byte_total = float(value) * 1024
                except (OverflowError, ValueError, TypeError):
                    raise ConfigError(
                        "config file %r: 'max_kb' must be a positive number (got %r)"
                        % (path, value)
                    )
                if not math.isfinite(byte_total):
                    raise ConfigError(
                        "config file %r: 'max_kb' must be a positive number (got %r)"
                        % (path, value)
                    )
                try:
                    byte_count = int(byte_total)
                except (OverflowError, ValueError):
                    raise ConfigError(
                        "config file %r: 'max_kb' must be a positive number (got %r)"
                        % (path, value)
                    )
                if byte_count < 1:
                    raise ConfigError(
                        "config file %r: 'max_kb' must be a positive number (got %r)"
                        % (path, value)
                    )
                checked[key] = value
            elif isinstance(value, str):
                # Reuse the CLI's numeric parsing so config and CLI agree.
                try:
                    parsed = kilobytes_to_bytes(value)
                except (OverflowError, ValueError, TypeError):
                    parsed = None
                if parsed is None or parsed < 1:
                    raise ConfigError(
                        "config file %r: 'max_kb' must be a positive number (got %r)"
                        % (path, value)
                    )
                checked[key] = value
            else:
                raise ConfigError(
                    "config file %r: 'max_kb' must be a positive number (got %r)" % (path, value)
                )
        elif key == "language":
            # Optional override: null means "auto-detect", otherwise a CLI choice.
            if value is None:
                checked[key] = None
            elif not isinstance(value, str) or value not in ALLOWED_LANGUAGES:
                raise ConfigError(
                    "config file %r: 'language' must be one of %s or null (got %r)"
                    % (path, ", ".join(ALLOWED_LANGUAGES), value)
                )
            else:
                checked[key] = value
    return checked


def add_input_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="*",
                        help="files or folders to read ('-' reads standard input)")
    parser.add_argument("--stdin", action="store_true", help="also read code from standard input")
    parser.add_argument("--paste", action="store_true",
                        help="type or paste code interactively (finish with a line saying END)")
    parser.add_argument("--language", choices=sorted(set(EXTENSION_LANGUAGES.values())),
                        help="force the language instead of detecting it")
    parser.add_argument("--max-kb", help="skip files larger than this many kilobytes "
                                         f"(default {MAX_FILE_BYTES // 1024}, or set {MAX_BYTES_ENV_VAR})")


def kilobytes_to_bytes(text):
    try:
        limit = float(text) * 1024
    except (ValueError, TypeError, OverflowError):
        return None
    # NaN, inf and values whose byte total overflows float cannot become an int
    if not math.isfinite(limit):
        return None
    try:
        return int(limit)
    except (OverflowError, ValueError):
        return None


def python_version_text() -> str:
    return ".".join(str(part) for part in sys.version_info[:3])


def _same_file_alias(output_path, candidate_path) -> bool:
    """True when two paths name the same file (path/symlink/hardlink).

    Fail closed: ambiguous resolution (OSError/ValueError) returns True so
    the caller blocks instead of risking a destructive overwrite.
    """
    try:
        out_real = os.path.realpath(os.path.abspath(output_path))
        cand_real = os.path.realpath(os.path.abspath(candidate_path))
    except (OSError, ValueError):
        return True
    if out_real == cand_real:
        return True
    try:
        if os.path.normcase(out_real) == os.path.normcase(cand_real):
            return True
    except (OSError, ValueError):
        return True
    try:
        if os.path.samefile(output_path, candidate_path):
            return True
    except OSError:
        pass
    except (ValueError, TypeError):
        return True
    return False


def output_matches_input(output_path, inputs) -> bool:
    """Check whether the output file is one of the files being analysed."""

    try:
        output_real = os.path.realpath(os.path.abspath(output_path))
    except (OSError, ValueError):
        # Ambiguous output path: fail closed without destructive operations.
        return True

    for code in inputs:
        # Ignore stdin and pasted snippets, which aren't filesystem paths.
        if code.name.startswith("<") and code.name.endswith(">"):
            continue

        try:
            input_real = os.path.realpath(os.path.abspath(code.name))
        except (OSError, ValueError):
            return True

        # Check whether both paths refer to the same underlying file.
        try:
            if os.path.samefile(output_real, input_real):
                return True
        except OSError:
            # Fall back to normalized path comparison.
            try:
                if os.path.normcase(output_real) == os.path.normcase(input_real):
                    return True
            except (OSError, ValueError):
                return True
        except (ValueError, TypeError):
            return True

    return False


def output_matches_requested_paths(output_path, requested_paths) -> bool:
    """Check --output against requested inputs, even when loading skips them.

    Covers direct file arguments and every existing file inside requested
    directory trees (nested included), catching same-pathname, symlink and
    hardlink aliases. New (non-existing) report paths inside a requested
    directory are allowed; existing files are blocked. Ambiguous paths fail
    closed (True) without any destructive operation.

    Conservative incomplete-traversal rule: directory walks never follow
    symlinked directories (followlinks=False, so no loop risk). If a walk
    is incomplete -- a listing error was reported or a symlinked directory
    entry was seen and therefore not descended into -- an existing output
    path is blocked regardless of location, because it could be a hardlink
    alias of an omitted nested file. New (non-existing) outputs still
    succeed, and complete readable trees are unaffected. Tradeoff: an
    unrelated pre-existing output combined with an incomplete tree is
    conservatively rejected.
    """
    if not output_path:
        return False
    reqs = [p for p in (requested_paths or []) if p != "-" and p != ""]
    if not reqs:
        return False
    for req in reqs:
        try:
            is_dir = os.path.isdir(req)
        except (OSError, ValueError):
            return True
        if is_dir:
            if _same_file_alias(output_path, req):
                return True
            walk_error = False
            saw_symlink_dir = False

            def _record_walk_error(_exc: OSError) -> None:
                nonlocal walk_error
                walk_error = True

            try:
                for current, dirs, files in os.walk(
                    req, onerror=_record_walk_error, followlinks=False
                ):
                    for dname in dirs:
                        # Never follow symlinked directories; record their
                        # presence so an existing output can fail closed.
                        try:
                            if os.path.islink(os.path.join(current, dname)):
                                saw_symlink_dir = True
                        except (OSError, ValueError):
                            walk_error = True
                        if _same_file_alias(output_path, os.path.join(current, dname)):
                            return True
                    for fname in files:
                        if _same_file_alias(output_path, os.path.join(current, fname)):
                            return True
            except (OSError, ValueError):
                return True
            # Fallback for entries the walk missed (unreadable dirs, symlink
            # dirs not descended into): block any existing path inside tree.
            # Additionally, if traversal was incomplete, block any existing
            # output regardless of location: it could be an external hardlink
            # alias of an omitted nested file.
            try:
                out_abs = os.path.abspath(output_path)
                dir_abs = os.path.abspath(req)
                out_real = os.path.realpath(out_abs)
                dir_real = os.path.realpath(dir_abs)
                inside = (
                    out_real == dir_real
                    or out_real.startswith(dir_real + os.sep)
                    or out_abs == dir_abs
                    or out_abs.startswith(dir_abs + os.sep)
                )
                if inside and (
                    os.path.lexists(output_path) or os.path.lexists(out_real)
                ):
                    return True
                if walk_error and inside:
                    # Could not fully enumerate; fail closed only when the
                    # output could be inside the unreadable area.
                    return True
                if (walk_error or saw_symlink_dir) and (
                    os.path.lexists(output_path) or os.path.lexists(out_real)
                ):
                    return True
            except (OSError, ValueError):
                return True
        else:
            if _same_file_alias(output_path, req):
                return True
    return False



def output_matches_config(output_path, config_path) -> bool:
    """Check whether the output file is the --config policy file.

    Catches the same path spelled differently plus symlink and hardlink
    aliases: realpath equality covers same-path/symlink, os.path.samefile
    covers hardlinks, normcase covers case-insensitive filesystems.
    """
    if not output_path or config_path is None or config_path == "":
        return False
    try:
        out_real = os.path.realpath(os.path.abspath(output_path))
        cfg_real = os.path.realpath(os.path.abspath(config_path))
        if out_real == cfg_real:
            return True
        if os.path.normcase(out_real) == os.path.normcase(cfg_real):
            return True
        try:
            if os.path.samefile(output_path, config_path):
                return True
        except OSError:
            pass
        except (ValueError, TypeError):
            return True
    except (OSError, ValueError):
        # Ambiguous paths: fail closed to avoid overwriting the policy file.
        return True
    return False


def emit(text: str, path=None, inputs=None, config_path=None,
         requested_paths=None) -> bool:
    if not path:
        print(text)
        return True

    # Prevent overwriting source files.
    if inputs and output_matches_input(path, inputs):
        print(
            f"error: output file '{path}' is also an input file. "
            "Choose a different output path.",
            file=sys.stderr
        )
        return False

    # Second line of defence: requested paths, even when loading skipped
    # them (e.g. --max-kb) or they live inside requested directory trees.
    if requested_paths and output_matches_requested_paths(path, requested_paths):
        print(
            f"error: output file '{path}' is also an input file. "
            "Choose a different output path.",
            file=sys.stderr
        )
        return False

    # Prevent overwriting the policy file itself (same path, symlink, hardlink).
    if config_path is not None and output_matches_config(path, config_path):
        print(
            f"error: output file '{path}' is also the config file '{config_path}'. "
            "Choose a different output path.",
            file=sys.stderr
        )
        return False

    folder = os.path.dirname(os.path.abspath(path))

    if not os.path.isdir(folder):
        print(f"error: the folder {folder} does not exist", file=sys.stderr)
        return False

    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")

    except OSError as exc:
        print(f"error: cannot write {path} ({exc.strerror or exc})", file=sys.stderr)
        return False

    print(
        f"report written to {path} ({os.path.getsize(path):,} bytes)",
        file=sys.stderr
    )

    return True



def gather(args):
    """Load the requested input and print any warnings.

    Returns the LoadResult (inputs + structured ``incomplete`` flag), or
    None when nothing was readable or --max-kb is invalid. Callers use
    ``result.inputs`` for scanning and ``result.incomplete`` for the
    fail_on incomplete-scan gate (structured status, never warning-text
    matching). Warnings are already echoed to stderr here.
    """
    # getattr with defaults: the `rules` subcommand uses default=SUPPRESS for
    # config-backed options so explicit CLI flags can be told apart from defaults.
    use_stdin = getattr(args, "stdin", False) or "-" in getattr(args, "paths", [])
    paths = [p for p in getattr(args, "paths", []) if p != "-"]
    max_bytes = None
    max_kb_raw = getattr(args, "max_kb", None)
    if max_kb_raw is not None:
        max_bytes = kilobytes_to_bytes(max_kb_raw)
        if max_bytes is None or max_bytes < 1:
            print(f"error: --max-kb needs a positive number, got {max_kb_raw!r}", file=sys.stderr)
            return None
    result = load_inputs(paths, use_stdin=use_stdin, paste=getattr(args, "paste", False),
                         language=getattr(args, "language", None),
                         max_bytes=max_bytes)
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if not result.inputs:
        print("error: no readable code to analyse. Give a file or folder, '-' for stdin, "
              "or --paste.", file=sys.stderr)
        return None
    return result


def cmd_read(args) -> int:
    result = gather(args)
    if result is None:
        return 2
    inputs = result.inputs
    print(f"{'input':<40} {'language':<11} {'lines':>6} {'chars':>8} {'chunks':>7}")
    for code in inputs:
        chunks = chunk_code(code)
        print(f"{code.name[:40]:<40} {code.language:<11} {len(code.lines):>6} "
              f"{len(code.text):>8} {len(chunks):>7}")
        if args.chunks:
            for chunk in chunks:
                print(f"    lines {chunk.start_line}-{chunk.end_line}")
    print(f"\n{len(inputs)} input(s) ready for analysis.")
    return 0

def meets_severity(severity, minimum):
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[minimum]

def cmd_rules(args) -> int:
    from rules.engine import analyze_many_with_status, list_rules

    # Narrow policy file: only --config explicitly given is ever read (no
    # implicit discovery). It may only repeat existing `rules` options.
    # An explicitly empty --config path is an error, never a silent bypass.
    config_path = getattr(args, "config", None)
    config: dict = {}
    if config_path is not None:
        try:
            config = load_policy_config(config_path)
        except ConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    # Precedence: explicit CLI flag > config file > built-in default.
    # The parser stores default=SUPPRESS for these options, so a missing
    # attribute means "not given on the CLI" (even when the CLI default value
    # equals the built-in default, spelling it out still counts as explicit).
    for key, builtin in CONFIG_DEFAULTS.items():
        if hasattr(args, key):
            continue  # explicit CLI value already on args; it wins
        if key in config:
            setattr(args, key, config[key])
        else:
            setattr(args, key, builtin)

    if getattr(args, "list_rules", False):
        current = None
        for script, description, rule in list_rules():
            if script != current:
                current = script
                print(f"\n{script}  -  {description}")
            langs = ",".join(rule.languages)
            print(f"  {rule.id}  {rule.severity:<8} {langs:<10} {rule.title}")
        return 0

    # Never overwrite the policy file itself, even via symlink/hardlink alias.
    # Check before scanning so the config is left untouched.
    output_path = getattr(args, "output", None)
    if output_path and config_path is not None and output_matches_config(output_path, config_path):
        print(
            f"error: output file '{output_path}' is also the config file "
            f"'{config_path}'. Choose a different output path.",
            file=sys.stderr
        )
        return 2

    # Never overwrite requested inputs, even when loading would skip them
    # (e.g. --max-kb) or they live inside requested directory trees.
    # Check before scanning so inputs are left untouched.
    requested_paths = [p for p in getattr(args, "paths", []) if p != "-"]
    if output_path and output_matches_requested_paths(output_path, requested_paths):
        print(
            f"error: output file '{output_path}' is also an input file. "
            "Choose a different output path.",
            file=sys.stderr
        )
        return 2

    result = gather(args)
    if result is None:
        return 2
    inputs = result.inputs
    # Exit precedence for `rules`: 2 (usage/config/output/no-input/incomplete
    # gate) beats 1 (fail_on threshold on a complete scan) beats 0 (clean).
    # --min-severity only filters the displayed report; --fail-on always
    # evaluates ALL unfiltered findings so hidden severities still trip the
    # gate when the scan is complete, whatever the format/report file.
    all_findings, analysis_incomplete = analyze_many_with_status(inputs)
    if analysis_incomplete:
        # Structured analysis-incomplete (rule check raised or discovery
        # skipped a contract-invalid/unimportable script). The engine already
        # emitted warnings.warn entries; add an explicit warning line so the
        # reason is visible even when warnings are filtered. No exception
        # escapes: results may be missing findings.
        print(
            "warning: incomplete analysis: one or more rule scripts failed "
            "or were skipped (contract/import); results may be missing findings",
            file=sys.stderr,
        )
        result.incomplete = True
    findings = [
        f for f in all_findings
        if meets_severity(f.severity, args.min_severity)
    ]
    if args.format == "json":
        report = format_json(findings, len(inputs))
    else:
        use_color = sys.stdout.isatty() and not args.no_color and not args.output
        report = format_text(findings, len(inputs), color=use_color)
    # Preserve the (filtered) report even for incomplete scans, then fail
    # closed when a gate was requested.
    if not emit(report, args.output, inputs, config_path, requested_paths):
        return 2
    # Structured incomplete-scan gate: uses result.incomplete (set by the
    # loader for missing/unreadable inputs, oversized/binary/empty skips,
    # directory-walk errors and symlinked directories not descended into, or
    # set above for incomplete analysis), never warning-text matching. Benign
    # warnings such as the successful Latin-1 fallback leave incomplete False.
    # Without a configured/explicit fail_on, partial scans keep their
    # historical behaviour (warnings + report + exit 0).
    if result.incomplete and args.fail_on:
        print(
            f"error: incomplete scan: some requested inputs were missing, "
            f"unreadable, skipped, unwalkable or incompletely analysed; "
            f"fail_on={args.fail_on!r} "
            f"requires a complete scan, so no gate verdict is reported",
            file=sys.stderr
        )
        return 2
    if args.fail_on and any(
        meets_severity(f.severity, args.fail_on) for f in all_findings
    ):
        # The gate tripped on unfiltered findings. When none of the displayed
        # (min-severity filtered) findings trip the gate, the report can look
        # empty/clean despite exit 1, so explain on stderr (stdout/JSON stays
        # untouched for machine consumers).
        if not any(
            meets_severity(f.severity, args.fail_on) for f in findings
        ):
            hidden = sum(
                1 for f in all_findings
                if meets_severity(f.severity, args.fail_on)
            )
            print(
                f"note: exit 1 because {hidden} finding(s) at/above "
                f"fail_on={args.fail_on!r} are hidden by "
                f"min-severity={args.min_severity!r} "
                f"(report shows {len(findings)} finding(s)); "
                f"lower --min-severity to display them",
                file=sys.stderr,
            )
        return 1
    return 0


def cmd_menu(args) -> int:
    from ui.menu import run_menu

    return run_menu(skip_intro=getattr(args, "no_intro", False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Script Kitty — local rule-based and AST secure code scanner.\n"
                    "Run without arguments in a terminal to launch the interactive cat menu.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {VERSION} (python {python_version_text()})")
    sub = parser.add_subparsers(dest="command", required=False)
    # each subparser stores its handler in args.func; main() dispatches on it

    menu_p = sub.add_parser("menu", help="launch the interactive Script Kitty terminal menu")
    menu_p.add_argument("--no-intro", action="store_true",
                        help="skip the startup cat loading animation")
    menu_p.set_defaults(func=cmd_menu)

    read = sub.add_parser("read", help="step 1: take input and show how it was parsed")
    add_input_args(read)
    read.add_argument("--chunks", action="store_true", help="list the review chunks of each input")
    read.set_defaults(func=cmd_read)

    rules = sub.add_parser("rules", help="step 2: rule-based security analysis")
    add_input_args(rules)
    rules.add_argument("--list-rules", action="store_true", help="show every rule and exit")
    # default=SUPPRESS marks "not given on the CLI" so explicit flags (even ones
    # equal to the built-in default) can override the --config file. cmd_rules
    # fills in config values, then built-in defaults, when the flag is absent.
    rules.add_argument("--format", choices=["text", "json"], default=argparse.SUPPRESS,
                       help="output format (default text)")
    rules.add_argument("--min-severity", choices=SEVERITIES, default=argparse.SUPPRESS,
                       help="hide findings below this severity (default info)")
    rules.add_argument("--fail-on", choices=SEVERITIES, default=argparse.SUPPRESS,
                       help="exit with status 1 if a finding at/above this severity exists")
    rules.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS,
                       help="disable colored severity badges in text output")
    rules.add_argument("--output", metavar="FILE", help="write the report to a file instead of the screen")
    rules.add_argument("--config", metavar="FILE", default=None,
                       help="JSON policy file with existing rules options only "
                            "(format, min_severity, fail_on, no_color, max_kb, language); "
                            "explicit CLI flags override it")
    # --language/--max-kb were added with normal defaults; switch them to
    # SUPPRESS for `rules` only so the same explicit-beats-config rule applies.
    for _action in rules._actions:
        if _action.dest in CONFIG_DEFAULTS:
            _action.default = argparse.SUPPRESS
    rules.set_defaults(func=cmd_rules)
    return parser


def main(argv=None) -> int:
    if sys.version_info < MINIMUM_PYTHON:
        needed = ".".join(str(part) for part in MINIMUM_PYTHON)
        print(f"error: Python {needed} or newer is required, this is {python_version_text()}",
              file=sys.stderr)
        return 2
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return cmd_menu(args)
        parser.print_help(sys.stderr)
        return 2
    return args.func(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\ninterrupted by user", file=sys.stderr)
        sys.exit(130)