"""Interactive terminal menu for Script Kitty (Secure Code Review).

Integrates the rule-based & AST scanner into a zero-dependency truecolor TUI
with an animated tuxedo cat startup loader, live animated menu, interactive
scanning/pasting/inspection workflows, and a built-in scrollable report viewer.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import math
import os
import re
import shlex
import shutil
import sys
import threading
import time
import textwrap

from core.chunker import chunk_code
from core.input_handler import (
    EXTENSION_LANGUAGES,
    MAX_FILE_BYTES,
    PASTE_END_MARKER,
    LoadResult,
    from_text,
    load_inputs,
)
from core.models import SEVERITIES, SEVERITY_RANK
from core.report import format_json, format_text
from rules.engine import analyze_many_with_status, list_rules, load_rules
import main as cli

from .kitty_art import (
    H,
    RESET,
    W,
    fg,
    pad_for,
    progress_bar,
    render,
    scan_scene,
    scene,
    title_lines,
)

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
if os.name == "nt":
    os.system("")  # enable ANSI escapes on Windows consoles

try:
    import msvcrt

    WIN = True
except ImportError:
    WIN = False
    import select
    import termios
    import tty


# --------------------------------------------------------------------------
# Colour palette for UI chrome
# --------------------------------------------------------------------------
ACCENT = (255, 150, 205)
ACCENT_ALT = (158, 148, 255)
TEXT_MAIN = (224, 224, 240)
TEXT_DIM = (150, 150, 175)
TEXT_MUTED = (110, 110, 140)
WARN_COL = (255, 204, 102)
OK_COL = (128, 232, 168)
ERR_COL = (255, 118, 134)

_SEV_RGB = {
    "critical": (255, 92, 114),
    "high": (255, 138, 102),
    "medium": (252, 204, 96),
    "low": (118, 214, 242),
    "info": (150, 154, 180),
}

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_LANGUAGES = [None] + sorted(set(EXTENSION_LANGUAGES.values()))
_MAX_KB_PRESETS = [None, 256, 512, 2048, 5120]


# --------------------------------------------------------------------------
# Menu state
# --------------------------------------------------------------------------
class MenuState:
    def __init__(self) -> None:
        self.min_severity = 0        # index into SEVERITIES ("info")
        self.report_format = 0       # 0 = "text", 1 = "json"
        self.language = 0            # index into _LANGUAGES (None = auto)
        self.max_kb = 0              # index into _MAX_KB_PRESETS (None = default)
        self.last_path = "samples"   # remembers last scanned/inspected path

    @property
    def severity_name(self) -> str:
        return SEVERITIES[self.min_severity]

    @property
    def format_name(self) -> str:
        return ("text", "json")[self.report_format]

    @property
    def language_value(self) -> str | None:
        return _LANGUAGES[self.language]

    @property
    def language_label(self) -> str:
        return self.language_value or "auto"

    @property
    def max_bytes_value(self) -> int | None:
        kb = _MAX_KB_PRESETS[self.max_kb]
        return None if kb is None else kb * 1024

    @property
    def max_kb_label(self) -> str:
        kb = _MAX_KB_PRESETS[self.max_kb]
        if kb is None:
            return f"{MAX_FILE_BYTES // 1024} KB (default)"
        return f"{kb} KB"


# --------------------------------------------------------------------------
# Low-level terminal I/O & keyboard handling
# --------------------------------------------------------------------------
class _TerminalSession:
    """Manages alternate screen, hidden cursor, and Unix cbreak mode."""

    def __init__(self) -> None:
        self.fd: int | None = None
        self.old_termios = None

    def enter(self) -> None:
        if not WIN:
            self.fd = sys.stdin.fileno()
            self.old_termios = termios.tcgetattr(self.fd)
            tty.setcbreak(self.fd)
        write("\x1b[?1049h\x1b[?25l\x1b]0;Script Kitty\x07")

    def exit(self) -> None:
        write(RESET + "\x1b[?25h\x1b[?1049l")
        if not WIN and self.fd is not None and self.old_termios is not None:
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self.old_termios)
            self.old_termios = None

    @contextmanager
    def cooked_input(self):
        """Temporarily restore normal line-editing mode and visible cursor."""
        if not WIN and self.fd is not None and self.old_termios is not None:
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self.old_termios)
        write(RESET + "\x1b[?25h")
        try:
            yield
        finally:
            write("\x1b[?25l")
            if not WIN and self.fd is not None:
                tty.setcbreak(self.fd)


def write(text: str) -> None:
    sys.stdout.write(text)
    sys.stdout.flush()


def clear() -> None:
    write("\x1b[2J\x1b[H")


def paint_frame(lines: list[str]) -> None:
    """Draw a full screen from the top-left without clear-screen flicker."""
    body = "\n".join(line + "\x1b[K" for line in lines)
    write("\x1b[H" + body + "\x1b[J")


def read_key(timeout: float | None = None) -> str | None:
    """Return a logical key name or lowercase char; None on timeout."""
    if WIN:
        end = None if timeout is None else time.time() + timeout
        while True:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    code = msvcrt.getwch()
                    return {
                        "H": "up",
                        "P": "down",
                        "K": "left",
                        "M": "right",
                        "I": "pgup",
                        "Q": "pgdn",
                        "G": "home",
                        "O": "end",
                    }.get(code, "")
                if ch == "\r":
                    return "enter"
                if ch == "\x1b":
                    return "esc"
                if ch == "\x03":
                    raise KeyboardInterrupt
                if ch == "G":
                    return "end"
                return ch.lower()
            if end is not None and time.time() >= end:
                return None
            time.sleep(0.01)

    fd = sys.stdin.fileno()
    if not select.select([fd], [], [], timeout)[0]:
        return None
    ch = os.read(fd, 1).decode("utf-8", "ignore")
    if ch == "\x1b":
        if select.select([fd], [], [], 0.03)[0]:
            seq = os.read(fd, 2).decode("utf-8", "ignore")
            if len(seq) == 2 and seq[0] == "[" and seq[1] in "123456":
                if select.select([fd], [], [], 0.02)[0]:
                    seq += os.read(fd, 1).decode("utf-8", "ignore")
            return {
                "[A": "up",
                "[B": "down",
                "[C": "right",
                "[D": "left",
                "OA": "up",
                "OB": "down",
                "OC": "right",
                "OD": "left",
                "[5~": "pgup",
                "[6~": "pgdn",
                "[H": "home",
                "[F": "end",
                "[1~": "home",
                "[4~": "end",
            }.get(seq, "")
        return "esc"
    if ch in ("\r", "\n"):
        return "enter"
    if ch == "\x03":
        raise KeyboardInterrupt
    if ch == "G":
        return "end"
    return ch.lower()


def _clip_ansi(line: str, max_cols: int) -> str:
    """Truncate a string containing ANSI SGR codes to at most ``max_cols`` visible cells."""
    if max_cols <= 0:
        return ""
    out: list[str] = []
    visible = 0
    pos = 0
    for match in _ANSI_RE.finditer(line):
        chunk = line[pos:match.start()]
        if visible + len(chunk) > max_cols:
            out.append(chunk[: max_cols - visible])
            out.append(RESET)
            return "".join(out)
        out.append(chunk)
        visible += len(chunk)
        out.append(match.group(0))
        pos = match.end()
    tail = line[pos:]
    if visible + len(tail) > max_cols:
        out.append(tail[: max_cols - visible])
        out.append(RESET)
    else:
        out.append(tail)
    return "".join(out)


def _save_report_file(text: str, path: str, inputs, *, requested_paths=(), config_path=None) -> tuple[bool, str]:
    # Recheck at save time: the filesystem may have changed since scanning.
    if config_path is not None and cli.output_matches_config(path, config_path):
        return False, f"Cannot overwrite config file '{path}'. Pick another path."
    # Unlike the CLI, the menu treats '-' as a literal filename, not stdin.
    literal_dash = "-" in requested_paths and cli.output_matches_config(path, "-")
    if (inputs and cli.output_matches_input(path, inputs)) or literal_dash or cli.output_matches_requested_paths(path, requested_paths):
        return False, f"Cannot overwrite input file '{path}'. Pick another path."
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        return False, f"Folder '{folder}' does not exist."
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    except OSError as exc:
        return False, f"Could not write '{path}': {exc.strerror or exc}"
    size = os.path.getsize(path)
    return True, f"Saved report to {path} ({size:,} bytes)"


# --------------------------------------------------------------------------
# Animated startup & background task loader
# --------------------------------------------------------------------------
def _run_with_cat_loader(
    work_fn,
    initial_status: str,
    *,
    min_duration: float = 0.7,
    show_banner: bool = True,
    allow_skip_when_done: bool = False,
    scene_fn=scene,
    busy_hint: str = "loading rules…",
    done_hint: str = "press any key to enter menu",
):
    """Run ``work_fn(update_status)`` in a background thread while animating the cat."""
    shared = {
        "status": initial_status,
        "done": False,
        "result": None,
        "error": None,
    }
    lock = threading.Lock()

    def update_status(msg: str) -> None:
        with lock:
            shared["status"] = msg

    def worker() -> None:
        try:
            shared["result"] = work_fn(update_status)
        except Exception as exc:
            shared["error"] = exc
        finally:
            with lock:
                shared["done"] = True

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    clear()
    t = 0.0
    fps = 24
    start = time.time()
    last = start
    prev_size = shutil.get_terminal_size()

    while True:
        now = time.time()
        elapsed = now - start
        with lock:
            done = shared["done"]
            status = shared["status"]

        if done and elapsed >= min_duration:
            if show_banner and elapsed < min_duration + 0.18:
                frac = 1.0
            else:
                break
        elif done:
            frac = min(1.0, elapsed / max(min_duration, 0.01))
        else:
            frac = min(0.90, 0.90 * (1.0 - pow(0.35, elapsed + 0.15)))

        cols, rows = shutil.get_terminal_size()
        if (cols, rows) != prev_size:
            clear()
            prev_size = (cols, rows)

        lines: list[str] = [""]
        if show_banner and rows >= 24 and cols >= 58:
            bpad = pad_for(58, cols)
            lines.extend(bpad + line for line in title_lines())
            sub = "local secure code scanner · rule-based & AST analysis"
            lines.append(pad_for(len(sub), cols) + fg(TEXT_DIM) + sub + RESET)
            lines.append("")

        frame = scene_fn(t)
        frame_h = len(frame) // 2
        frame_w = len(frame[0]) if frame else W
        if cols >= frame_w and rows >= frame_h + 6:
            lines.extend(render(frame, cols))
            lines.append("")

        bar_w = min(36, max(16, cols - 14))
        pct = int(round(frac * 100))
        bar_line = f"{progress_bar(frac, bar_w)}  {fg(ACCENT)}{pct:3d}%{RESET}"
        lines.append(pad_for(bar_w + 6, cols) + bar_line)

        trimmed = status[: max(10, cols - 4)]
        lines.append(pad_for(len(trimmed), cols) + fg(TEXT_DIM) + trimmed + RESET)

        if allow_skip_when_done:
            hint = done_hint if done else busy_hint
            lines.append("")
            lines.append(pad_for(len(hint), cols) + fg(TEXT_MUTED) + hint + RESET)

        paint_frame(lines)

        key = read_key(1.0 / fps)
        now = time.time()
        t += now - last
        last = now

        if allow_skip_when_done and done and key is not None:
            break

    thread.join()
    if shared["error"] is not None:
        raise shared["error"]
    return shared["result"]


def _startup_loading() -> tuple[int, int]:
    """Play the cute startup cat animation while loading the rule engine."""

    def load_engine(update_status):
        update_status("Waking up Script Kitty…")
        modules = load_rules()
        rule_count = sum(len(mod.RULES) for mod in modules)
        update_status(f"Ready! {len(modules)} rule scripts · {rule_count} checks loaded")
        return len(modules), rule_count

    return _run_with_cat_loader(
        load_engine,
        initial_status="Loading security rule engine…",
        min_duration=2.4,
        show_banner=True,
        allow_skip_when_done=True,
    )


# --------------------------------------------------------------------------
# Interactive prompts & scrollable viewer
# --------------------------------------------------------------------------
def _cmd_line(command: str, description: str, width: int = 28) -> str:
    """Format a command + description pair for interactive guidance blocks."""
    return f"  {fg(ACCENT_ALT)}{command:<{width}}{RESET}{fg(TEXT_MAIN)}{description}{RESET}"


def _prompt_line(
    session: _TerminalSession,
    title: str,
    prompt_label: str,
    *,
    default: str = "",
    hints: list[str] | None = None,
    guide_lines: list[str] | None = None,
    notice_lines: list[str] | None = None,
) -> str | None:
    """Ask the user for a single line of text in cooked mode. Returns None on cancel."""
    clear()
    cols = shutil.get_terminal_size().columns
    out: list[str] = ["", "  " + fg(ACCENT) + "\x1b[1m" + title + RESET, ""]
    if hints:
        for hint in hints:
            out.append("  " + fg(TEXT_DIM) + _clip_ansi(hint, cols - 4) + RESET)
        out.append("")
    if guide_lines:
        for line in guide_lines:
            out.append("  " + _clip_ansi(line, cols - 4) + RESET)
        out.append("")
    if notice_lines:
        for line in notice_lines:
            out.append("  " + _clip_ansi(line, cols - 4) + RESET)
        out.append("")
    suffix = f" [{default}]" if default else ""
    out.append(f"  {fg(TEXT_MAIN)}{prompt_label}{fg(TEXT_DIM)}{suffix}{fg(TEXT_MAIN)}: {RESET}")
    write("\n".join(out))
    with session.cooked_input():
        try:
            raw = input()
        except (EOFError, KeyboardInterrupt):
            return None
    value = raw.strip()
    if not value:
        return default if default else None
    return value


def _split_tokens(raw: str) -> tuple[list[str] | None, str | None]:
    """Split a typed command string into tokens while preserving Windows path backslashes."""
    try:
        tokens = shlex.split(raw, posix=(os.name != "nt"))
    except ValueError as exc:
        return None, f"Could not parse input: {exc}"
    cleaned: list[str] = []
    for tok in tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
            tok = tok[1:-1]
        cleaned.append(tok)
    return cleaned, None


def _parse_kb_to_bytes(text: str) -> int | None:
    try:
        limit = float(text) * 1024
    except ValueError:
        return None
    if not math.isfinite(limit) or limit < 1:
        return None
    return int(limit)


def _format_paths_display(paths: list[str]) -> str:
    return " ".join(f'"{p}"' if " " in p else p for p in paths)


def _default_paths(state: MenuState) -> list[str]:
    tokens, _ = _split_tokens(state.last_path)
    return tokens if tokens else [state.last_path]


def _format_dir_listing(folder: str = ".") -> list[str]:
    """Return a concise colour-coded listing of folders and scannable files."""
    target = folder or "."
    if not os.path.isdir(target):
        return [fg(ERR_COL) + f"Folder not found: {target}" + RESET]
    try:
        entries = sorted(os.listdir(target))
    except OSError as exc:
        return [fg(ERR_COL) + f"Cannot list '{target}': {exc.strerror or exc}" + RESET]

    dirs: list[str] = []
    files: list[str] = []
    for name in entries:
        if name.startswith(".") or name == "__pycache__":
            continue
        full = os.path.join(target, name)
        if os.path.isdir(full):
            dirs.append(name + "/")
        else:
            ext = os.path.splitext(name)[1].lower()
            if ext in EXTENSION_LANGUAGES:
                files.append(name)

    label = target if target != "." else "current folder"
    lines = [fg(ACCENT) + f"Contents of {label}:" + RESET]
    if dirs:
        lines.append("  " + fg(ACCENT_ALT) + "Folders: " + RESET + fg(TEXT_MAIN) + ", ".join(dirs[:12]) + RESET)
    if files:
        suffix = f" (+{len(files) - 12} more)" if len(files) > 12 else ""
        lines.append("  " + fg(OK_COL) + "Files:   " + RESET + fg(TEXT_MAIN) + ", ".join(files[:12]) + suffix + RESET)
    if not dirs and not files:
        lines.append("  " + fg(TEXT_DIM) + "(no folders or supported source files here)" + RESET)
    return lines


def _parse_scan_command(raw: str, state: MenuState) -> dict:
    """Parse user input at the Scan prompt (paths, inline flags, and helper commands)."""
    tokens, err = _split_tokens(raw)
    if err is not None:
        return {"action": "error", "message": err}
    if not tokens:
        tokens = [state.last_path]

    cmd = tokens[0].lower()
    if cmd in ("back", "q", "quit", "exit", "cancel"):
        return {"action": "back"}
    if cmd in ("rules", "--list-rules"):
        return {"action": "rules"}
    if cmd in ("ls", "dir"):
        folder = tokens[1] if len(tokens) > 1 else "."
        return {"action": "ls", "folder": folder}
    if cmd in ("help", "?"):
        return {"action": "help"}

    min_severity = state.severity_name
    report_format = state.report_format
    language = state.language_value
    max_bytes = state.max_bytes_value
    output_path: str | None = None
    explicit = set()
    config_path = None
    no_color = False
    fail_on = None
    paths: list[str] = []
    valid_langs = sorted(set(EXTENSION_LANGUAGES.values()))

    value_options = {"--min-severity", "--format", "--language", "--max-kb",
                     "--config", "--fail-on", "--output", "-o"}
    # Normalize only known value-taking options, preserving additional '=' signs.
    normalized = []
    for token in tokens:
        option, sep, value = token.partition('=')
        if sep and option in value_options:
            normalized.extend((option, value))
        else:
            normalized.append(token)
    tokens = normalized

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in value_options and (i + 1 >= len(tokens) or not tokens[i + 1]
                                     or (tokens[i + 1].startswith('-') and tokens[i + 1] != '-')):
            return {"action": "error", "message": f"{tok} needs a value."}
        if tok == "--min-severity":
            if i + 1 >= len(tokens):
                return {"action": "error", "message": "--min-severity needs a value: " + ", ".join(SEVERITIES)}
            val = tokens[i + 1].lower()
            if val not in SEVERITIES:
                return {"action": "error", "message": f"Invalid severity '{val}'. Choose: {', '.join(SEVERITIES)}"}
            min_severity = val
            explicit.add("min_severity")
            i += 2
        elif tok == "--format":
            if i + 1 >= len(tokens):
                return {"action": "error", "message": "--format needs 'text' or 'json'."}
            val = tokens[i + 1].lower()
            if val not in ("text", "json"):
                return {"action": "error", "message": f"Invalid format '{val}'. Choose: text or json."}
            report_format = 1 if val == "json" else 0
            explicit.add("format")
            i += 2
        elif tok == "--language":
            if i + 1 >= len(tokens):
                return {"action": "error", "message": "--language needs a language: " + ", ".join(valid_langs)}
            explicit.add("language")
            val = tokens[i + 1].lower()
            if val == "auto":
                language = None
            elif val in valid_langs:
                language = val
            else:
                return {"action": "error", "message": f"Unknown language '{val}'. Choose: {', '.join(valid_langs)}"}
            i += 2
        elif tok == "--max-kb":
            if i + 1 >= len(tokens):
                return {"action": "error", "message": "--max-kb needs a positive number (e.g. --max-kb 500)."}
            parsed = _parse_kb_to_bytes(tokens[i + 1])
            if parsed is None:
                return {"action": "error", "message": f"--max-kb needs a positive number, got '{tokens[i + 1]}'."}
            max_bytes = parsed
            explicit.add("max_kb")
            i += 2
        elif tok == "--config":
            if i + 1 >= len(tokens):
                return {"action": "error", "message": "--config needs a policy file path."}
            config_path = tokens[i + 1]
            i += 2
        elif tok == "--fail-on":
            if i + 1 >= len(tokens) or tokens[i + 1].lower() not in SEVERITIES:
                return {"action": "error", "message": "--fail-on needs a severity: " + ", ".join(SEVERITIES)}
            fail_on = tokens[i + 1].lower()
            explicit.add("fail_on")
            i += 2
        elif tok == "--no-color":
            no_color = True
            explicit.add("no_color")
            i += 1
        elif tok in ("--output", "-o"):
            if i + 1 >= len(tokens):
                return {"action": "error", "message": f"{tok} needs a destination file path (e.g. --output report.txt)."}
            output_path = tokens[i + 1]
            i += 2
        elif tok.startswith("-"):
            return {
                "action": "error",
                "message": (
                    f"Unknown option '{tok}'. Supported flags: "
                    "--config, --min-severity, --format, --language, --max-kb, --fail-on, --no-color, --output."
                ),
            }
        else:
            paths.append(tok)
            i += 1

    if not paths:
        paths = _default_paths(state)

    # Validate the entire policy even when explicit flags override fields.
    if config_path is not None:
        try:
            config = cli.load_policy_config(config_path)
        except cli.ConfigError as exc:
            return {"action": "error", "message": str(exc), "config_path": config_path}
        if "min_severity" in config and "min_severity" not in explicit:
            min_severity = config["min_severity"]
        if "format" in config and "format" not in explicit:
            report_format = int(config["format"] == "json")
        if "language" in config and "language" not in explicit:
            language = config["language"]
        if "max_kb" in config and "max_kb" not in explicit:
            max_bytes = None if config["max_kb"] is None else cli.kilobytes_to_bytes(config["max_kb"])
        if "no_color" in config and "no_color" not in explicit:
            no_color = config["no_color"]
        if "fail_on" in config and "fail_on" not in explicit:
            fail_on = config["fail_on"]

    return {
        "action": "scan",
        "paths": paths,
        "display_target": _format_paths_display(paths),
        "min_severity": min_severity,
        "report_format": report_format,
        "language": language,
        "max_bytes": max_bytes,
        "output_path": output_path,
        "config_path": config_path,
        "no_color": no_color,
        "fail_on": fail_on,
    }


def _parse_inspect_command(raw: str, state: MenuState) -> dict:
    """Parse user input at the Inspect Inputs prompt."""
    tokens, err = _split_tokens(raw)
    if err is not None:
        return {"action": "error", "message": err}
    if not tokens:
        tokens = [state.last_path]

    cmd = tokens[0].lower()
    if cmd in ("back", "q", "quit", "exit", "cancel"):
        return {"action": "back"}
    if cmd in ("ls", "dir"):
        folder = tokens[1] if len(tokens) > 1 else "."
        return {"action": "ls", "folder": folder}
    if cmd in ("help", "?"):
        return {"action": "help"}

    show_chunks = True
    language = state.language_value
    max_bytes = state.max_bytes_value
    paths: list[str] = []
    valid_langs = sorted(set(EXTENSION_LANGUAGES.values()))

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--chunks":
            show_chunks = True
            i += 1
        elif tok == "--no-chunks":
            show_chunks = False
            i += 1
        elif tok == "--language":
            if i + 1 >= len(tokens):
                return {"action": "error", "message": "--language needs a language: " + ", ".join(valid_langs)}
            val = tokens[i + 1].lower()
            if val == "auto":
                language = None
            elif val in valid_langs:
                language = val
            else:
                return {"action": "error", "message": f"Unknown language '{val}'. Choose: {', '.join(valid_langs)}"}
            i += 2
        elif tok == "--max-kb":
            if i + 1 >= len(tokens):
                return {"action": "error", "message": "--max-kb needs a positive number (e.g. --max-kb 500)."}
            parsed = _parse_kb_to_bytes(tokens[i + 1])
            if parsed is None:
                return {"action": "error", "message": f"--max-kb needs a positive number, got '{tokens[i + 1]}'."}
            max_bytes = parsed
            i += 2
        elif tok.startswith("-"):
            return {
                "action": "error",
                "message": f"Unknown option '{tok}'. Supported flags: --chunks, --no-chunks, --language, --max-kb.",
            }
        else:
            paths.append(tok)
            i += 1

    if not paths:
        paths = _default_paths(state)

    return {
        "action": "inspect",
        "paths": paths,
        "display_target": _format_paths_display(paths),
        "show_chunks": show_chunks,
        "language": language,
        "max_bytes": max_bytes,
    }


def _scrollable_view(
    session: _TerminalSession,
    title: str,
    get_lines,
    *,
    footer_extra: str = "",
    on_key=None,
) -> None:
    """Display an arbitrary list of (optionally ANSI-coloured) lines with scrolling."""
    offset = 0
    status_msg = ""
    status_col = OK_COL
    prev_size = shutil.get_terminal_size()
    clear()

    while True:
        cols, rows = shutil.get_terminal_size()
        if (cols, rows) != prev_size:
            clear()
            prev_size = (cols, rows)

        content_lines = get_lines()
        view_h = max(4, rows - 5)
        max_offset = max(0, len(content_lines) - view_h)
        offset = max(0, min(offset, max_offset))

        start_ln = offset + 1 if content_lines else 0
        end_ln = min(len(content_lines), offset + view_h)
        pos_text = f"lines {start_ln}-{end_ln} / {len(content_lines)}"
        gap = max(2, cols - len(title) - len(pos_text) - 4)
        header = (
            "  "
            + fg(ACCENT)
            + "\x1b[1m"
            + title
            + RESET
            + " " * gap
            + fg(TEXT_DIM)
            + pos_text
            + RESET
        )
        divider = "  " + fg(TEXT_MUTED) + "─" * max(10, cols - 4) + RESET

        frame = [header, divider]
        for line in content_lines[offset : offset + view_h]:
            frame.append("  " + _clip_ansi(line, max(10, cols - 3)))
        while len(frame) < view_h + 2:
            frame.append("")

        frame.append(divider)
        if status_msg:
            frame.append("  " + fg(status_col) + _clip_ansi(status_msg, cols - 4) + RESET)
        else:
            foot = "↑/↓ scroll · PgUp/PgDn page · g/G top/end"
            if footer_extra:
                foot += " · " + footer_extra
            foot += " · q back"
            frame.append("  " + fg(TEXT_MUTED) + _clip_ansi(foot, cols - 4) + RESET)

        paint_frame(frame)
        key = read_key()
        status_msg = ""

        if key in ("q", "esc"):
            return
        elif key in ("down", "j"):
            offset = min(max_offset, offset + 1)
        elif key in ("up", "k"):
            offset = max(0, offset - 1)
        elif key in ("pgdn", " ", "d"):
            offset = min(max_offset, offset + max(1, view_h - 2))
        elif key in ("pgup", "u"):
            offset = max(0, offset - max(1, view_h - 2))
        elif key in ("home", "g"):
            offset = 0
        elif key == "end":
            offset = max_offset
        elif on_key is not None and key is not None:
            feedback = on_key(key, session)
            if feedback is not None:
                ok, msg = feedback
                status_msg = msg
                status_col = OK_COL if ok else ERR_COL


# --------------------------------------------------------------------------
# Project feature screens
# --------------------------------------------------------------------------
def _policy_gate(load_result, all_findings, threshold):
    if not threshold:
        return None
    if load_result.incomplete or not load_result.inputs:
        status = "INCOMPLETE"
    elif any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold] for f in all_findings):
        status = "FAIL"
    else:
        status = "PASS"
    return {"status": status, "threshold": threshold}


def _menu_report(findings, load_result, report_format, gate, *, color=False):
    incomplete = load_result.incomplete or not load_result.inputs
    warnings = load_result.warnings or ["Input loading or analysis was incomplete; no clean conclusion is possible."]
    if report_format == 1:
        report = format_json(findings, len(load_result.inputs))
        if gate is not None or incomplete:
            data = json.loads(report)
            if gate is not None:
                data["policy_gate"] = gate
            if incomplete:
                data["scan_status"] = "INCOMPLETE"
                data["warnings"] = warnings
            report = json.dumps(data, indent=2)
        return report
    report = format_text(findings, len(load_result.inputs), color=color)
    if incomplete:
        report = ("Scan: INCOMPLETE — no clean conclusion is possible.\n"
                  + "\n".join(f"warning: {warning}" for warning in warnings)
                  + "\n\n" + report)
    if gate is not None:
        report = f"Policy gate: {gate['status']} (threshold: {gate['threshold']})\n\n{report}"
    return report


def _show_scan_results(
    session: _TerminalSession,
    state: MenuState,
    source_label: str,
    load_result: LoadResult,
    findings,
    *,
    min_severity: str | None = None,
    initial_format: int | None = None,
    saved_notice: tuple[bool, str] | None = None,
    requested_paths=(),
    config_path=None,
    options=None,
    all_findings=None,
) -> None:
    fmt = [state.report_format if initial_format is None else initial_format]  # 0=text, 1=json
    sev_label = min_severity or state.severity_name
    gate = _policy_gate(load_result, all_findings or [], (options or {}).get('fail_on'))

    def build_report(color: bool) -> str:
        return _menu_report(findings, load_result, fmt[0], gate, color=color)

    def get_lines() -> list[str]:
        lines: list[str] = []
        if saved_notice is not None:
            ok, msg = saved_notice
            lines.append(fg(OK_COL if ok else ERR_COL) + msg + RESET)
            lines.append("")
        if load_result.warnings:
            for warn in load_result.warnings:
                lines.append(fg(WARN_COL) + f"warning: {warn}" + RESET)
            lines.append("")
        mode_tag = "JSON" if fmt[0] == 1 else "Text"
        lines.append(fg(TEXT_DIM) + f"Target: {source_label}" + RESET)
        lines.append(fg(TEXT_DIM) + f"Min severity: {sev_label} · Format: {mode_tag}" + RESET)
        if options is not None:
            lines.append(f"Policy: {config_path if config_path is not None else '(none)'}")
            lines.append(f"Language: {options['language'] or 'auto'} · Max bytes: {options['max_bytes'] if options['max_bytes'] is not None else MAX_FILE_BYTES}")
            lines.append(f"No color: {options['no_color']} · Fail on: {options['fail_on'] or 'none'}")
            threshold = options['fail_on']
            if gate is not None:
                if gate['status'] == 'INCOMPLETE':
                    lines.append("Gate: INCOMPLETE — no verdict; scan or analysis was incomplete.")
                else:
                    gated = [f for f in (all_findings or []) if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]]
                    visible = [f for f in findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]]
                    if gated:
                        lines.append(f"Gate: FAIL — {len(gated)} finding(s) at/above {threshold}; {len(gated) - len(visible)} hidden by filter.")
                    else:
                        lines.append(f"Gate: PASS — no findings at/above {threshold}.")
                lines.append("Menu gate is informational; use CLI rules for CI exit status.")
        lines.append(
            fg(TEXT_MUTED)
            + "What you can do:  f toggle Text/JSON  ·  s save report to file  ·  ↑/↓ scroll  ·  q back"
            + RESET
        )
        lines.append("")
        lines.extend(build_report(color=(fmt[0] == 0 and not (options or {}).get('no_color', False))).splitlines())
        return lines

    def handle_key(key: str, sess: _TerminalSession):
        if key == "f":
            fmt[0] = 1 - fmt[0]
            state.report_format = fmt[0]
            return True, f"Switched view to {('text', 'json')[fmt[0]]} format."
        if key == "s":
            ext = "json" if fmt[0] == 1 else "txt"
            out_path = _prompt_line(
                sess,
                "Save Security Report",
                "Output file path",
                default=f"report.{ext}",
                guide_lines=[
                    fg(ACCENT) + "What you can type:" + RESET,
                    _cmd_line("Enter", f"Save to default file (report.{ext})", 24),
                    _cmd_line("<path/to/file>", "Save to a custom file path (e.g. out/audit.txt)", 24),
                    _cmd_line("Ctrl-C", "Cancel and return to the report viewer", 24),
                ],
            )
            clear()
            if not out_path:
                return False, "Save cancelled."
            return _save_report_file(build_report(color=False), out_path, load_result.inputs,
                                     requested_paths=requested_paths, config_path=config_path)
        return None

    _scrollable_view(
        session,
        f"Scan Results — {source_label}",
        get_lines,
        footer_extra="s save · f text/json",
        on_key=handle_key,
    )


def _screen_scan_path(session: _TerminalSession, state: MenuState) -> None:
    notice_lines: list[str] | None = None

    while True:
        guide_lines = [
            fg(TEXT_DIM)
            + f"Active defaults: min-severity={state.severity_name}, format={state.format_name}, "
            f"language={state.language_label}, max-size={state.max_kb_label}"
            + RESET,
            "",
            fg(ACCENT) + "Commands you can type:" + RESET,
            _cmd_line("<path> [path2 ...]", f"Scan file(s) or folder(s)  (Enter = {state.last_path})"),
            _cmd_line("--min-severity <lvl>", "Filter minimum severity: info, low, medium, high, critical"),
            _cmd_line("--format <text|json>", "Output report in text or json format"),
            _cmd_line("--language <lang>", "Force language (python, javascript, c, php, ...) or auto"),
            _cmd_line("--max-kb <number>", "Skip files larger than N kilobytes"),
            _cmd_line("--config <file>", "Use an explicit JSON policy file"),
            _cmd_line("--fail-on <severity>", "Show an informational gate result"),
            _cmd_line("--no-color", "Disable report colors"),
            _cmd_line("--output <file>", "Save the report straight to a file (alias: -o)"),
            _cmd_line("ls [folder]", "List folders and scannable source files"),
            _cmd_line("rules", "Browse all active security rules"),
            _cmd_line("back  /  q", "Return to main menu  (or press Ctrl-C)"),
            "",
            fg(ACCENT) + "Examples:" + RESET,
            "  " + fg(TEXT_DIM) + "samples" + RESET,
            "  " + fg(TEXT_DIM) + "samples/vulnerable_app.py --min-severity high" + RESET,
            "  " + fg(TEXT_DIM) + "samples --format json --output report.json" + RESET,
        ]

        raw = _prompt_line(
            session,
            "Scan File or Folder",
            "Scan command",
            default=state.last_path,
            guide_lines=guide_lines,
            notice_lines=notice_lines,
        )
        if raw is None:
            return

        parsed = _parse_scan_command(raw, state)
        action = parsed["action"]
        if action == "back":
            return
        if action == "rules":
            _screen_list_rules(session)
            notice_lines = None
            continue
        if action == "ls":
            notice_lines = _format_dir_listing(parsed["folder"])
            continue
        if action == "help":
            notice_lines = [
                fg(OK_COL)
                + "Tip: combine any path with flags, e.g. `samples --min-severity high --format json`."
                + RESET
            ]
            continue
        if action == "error":
            if "config_path" in parsed:
                path = parsed["config_path"]
                reason = parsed["message"].replace(repr(path), "", 1).replace("  ", " ").strip()
                cols, rows = shutil.get_terminal_size()
                width = max(10, cols - 4)
                # Keep the reason and a recognizable path near the prompt.
                reason_lines = textwrap.wrap(reason, width=width)[:max(1, rows - 5)]
                path_width = max(4, width - len("Policy: "))
                shown = path if len(path) <= path_width else "..." + path[-(path_width - 3):]
                notice_lines = [fg(ERR_COL) + line + RESET for line in reason_lines]
                notice_lines.append(fg(TEXT_DIM) + "Policy: " + shown + RESET)
            else:
                notice_lines = [fg(ERR_COL) + parsed["message"] + RESET]
            continue

        paths = parsed["paths"]
        target = parsed["display_target"]
        min_severity = parsed["min_severity"]
        report_format = parsed["report_format"]
        language = parsed["language"]
        max_bytes = parsed["max_bytes"]
        output_path = parsed["output_path"]
        state.last_path = target

        def do_scan(update_status):
            update_status(f"Reading inputs from {target}…")
            loaded = load_inputs(
                paths,
                language=language,
                max_bytes=max_bytes,
            )
            if not loaded.inputs:
                return loaded, [], []
            update_status(f"Scanning {len(loaded.inputs)} input(s) with rules & AST…")
            min_rank = SEVERITY_RANK[min_severity]
            all_found, analysis_incomplete = analyze_many_with_status(loaded.inputs)
            if analysis_incomplete:
                loaded.incomplete = True
                loaded.warnings.append("Incomplete analysis: one or more rule scripts failed or were skipped.")
            found = [f for f in all_found if SEVERITY_RANK[f.severity] >= min_rank]
            update_status(f"Done! {len(found)} finding(s) across {len(loaded.inputs)} input(s)")
            return loaded, found, all_found

        loaded, findings, all_findings = _run_with_cat_loader(
            do_scan,
            initial_status=f"Preparing scan for {target}…",
            min_duration=2.4,
            show_banner=False,
            allow_skip_when_done=True,
            scene_fn=scan_scene,
            busy_hint="scanning with rules & AST…",
            done_hint="press any key to view results",
        )

        if not loaded.inputs and not parsed['fail_on']:
            lines = [fg(WARN_COL) + f"warning: {w}" + RESET for w in loaded.warnings]
            lines.append("")
            lines.append(fg(ERR_COL) + "No readable code was found to analyse." + RESET)
            if output_path:
                lines.append(fg(ERR_COL) + "Report not saved: no readable inputs." + RESET)
            _scrollable_view(session, f"Scan — {target}", lambda: lines)
            return

        saved_notice = None
        if output_path:
            gate = _policy_gate(loaded, all_findings, parsed['fail_on'])
            report_text = _menu_report(findings, loaded, report_format, gate)
            saved_notice = _save_report_file(report_text, output_path, loaded.inputs,
                                             requested_paths=paths, config_path=parsed['config_path'])

        _show_scan_results(
            session,
            state,
            target,
            loaded,
            findings,
            min_severity=min_severity,
            initial_format=report_format,
            saved_notice=saved_notice,
            requested_paths=paths,
            config_path=parsed['config_path'],
            options=parsed,
            all_findings=all_findings,
        )
        return


def _screen_paste_scan(session: _TerminalSession, state: MenuState) -> None:
    clear()
    eof_hint = "Ctrl-Z then Enter" if WIN else "Ctrl-D"
    lines = [
        "",
        "  " + fg(ACCENT) + "\x1b[1mPaste & Scan Code" + RESET,
        "",
        "  "
        + fg(TEXT_DIM)
        + f"Active settings: language={state.language_label}, min-severity={state.severity_name}, "
        f"format={state.format_name}"
        + RESET,
        "",
        "  " + fg(ACCENT) + "What you can do & commands you can type:" + RESET,
        "  " + _cmd_line("Paste / type code", "Enter any Python, JS, C/C++, PHP, Java, Go, Ruby, or Shell snippet", 24),
        "  " + _cmd_line(PASTE_END_MARKER, f"Type {PASTE_END_MARKER} on its own line (or {eof_hint}) to start scanning", 24),
        "  " + _cmd_line("CANCEL", "Type CANCEL on its own line (or press Ctrl-C) to return to menu", 24),
        "",
        "  " + fg(TEXT_MUTED) + "Paste your code below:" + RESET,
        "",
    ]
    write("\n".join(lines))

    loaded = LoadResult()
    pasted_lines: list[str] = []
    with session.cooked_input():
        try:
            while True:
                try:
                    line = input()
                except EOFError:
                    break
                stripped = line.strip()
                if stripped == "CANCEL":
                    return
                if stripped == PASTE_END_MARKER:
                    break
                pasted_lines.append(line)
        except KeyboardInterrupt:
            return

    text = "\n".join(pasted_lines)
    if text.strip():
        loaded.inputs.append(from_text(text, name="<pasted>", language=state.language_value))
    else:
        loaded.warnings.append("<pasted>: nothing was pasted")

    if not loaded.inputs:
        msg_lines = [fg(WARN_COL) + f"warning: {w}" + RESET for w in loaded.warnings]
        msg_lines.append("")
        msg_lines.append(fg(TEXT_DIM) + "Nothing was pasted to scan." + RESET)
        _scrollable_view(session, "Paste & Scan", lambda: msg_lines)
        return

    def do_scan(update_status):
        update_status("Analysing pasted snippet with rules & AST…")
        min_rank = SEVERITY_RANK[state.severity_name]
        all_found, analysis_incomplete = analyze_many_with_status(loaded.inputs)
        if analysis_incomplete:
            loaded.incomplete = True
            loaded.warnings.append("Incomplete analysis: one or more rule scripts failed or were skipped.")
        found = [f for f in all_found if SEVERITY_RANK[f.severity] >= min_rank]
        update_status(f"Done! {len(found)} finding(s)")
        return found

    findings = _run_with_cat_loader(
        do_scan,
        initial_status="Scanning pasted snippet…",
        min_duration=2.4,
        show_banner=False,
        allow_skip_when_done=True,
        scene_fn=scan_scene,
        busy_hint="scanning pasted snippet…",
        done_hint="press any key to view results",
    )
    _show_scan_results(session, state, "<pasted>", loaded, findings)


def _screen_inspect_inputs(session: _TerminalSession, state: MenuState) -> None:
    notice_lines: list[str] | None = None

    while True:
        guide_lines = [
            fg(TEXT_DIM)
            + "Preview detected language, line/character counts, and review chunks (Step 1: read)."
            + RESET,
            "",
            fg(ACCENT) + "Commands you can type:" + RESET,
            _cmd_line("<path> [path2 ...]", f"Inspect file(s) or folder(s)  (Enter = {state.last_path})"),
            _cmd_line("--chunks / --no-chunks", "Start with review chunk line ranges expanded or hidden"),
            _cmd_line("--language <lang>", "Force language instead of auto-detecting"),
            _cmd_line("--max-kb <number>", "Skip files larger than N kilobytes"),
            _cmd_line("ls [folder]", "List folders and supported source files"),
            _cmd_line("back  /  q", "Return to main menu  (or press Ctrl-C)"),
            "",
            fg(ACCENT) + "Examples:" + RESET,
            "  " + fg(TEXT_DIM) + "samples" + RESET,
            "  " + fg(TEXT_DIM) + "samples/vulnerable_app.py --chunks" + RESET,
        ]

        raw = _prompt_line(
            session,
            "Inspect Inputs (Step 1: read)",
            "Inspect command",
            default=state.last_path,
            guide_lines=guide_lines,
            notice_lines=notice_lines,
        )
        if raw is None:
            return

        parsed = _parse_inspect_command(raw, state)
        action = parsed["action"]
        if action == "back":
            return
        if action == "ls":
            notice_lines = _format_dir_listing(parsed["folder"])
            continue
        if action == "help":
            notice_lines = [
                fg(OK_COL) + "Tip: type a path (or press Enter) and press `c` in the viewer to toggle chunks." + RESET
            ]
            continue
        if action == "error":
            notice_lines = [fg(ERR_COL) + parsed["message"] + RESET]
            continue

        paths = parsed["paths"]
        target = parsed["display_target"]
        language = parsed["language"]
        max_bytes = parsed["max_bytes"]
        state.last_path = target

        def do_read(update_status):
            update_status(f"Parsing files in {target}…")
            loaded = load_inputs(
                paths,
                language=language,
                max_bytes=max_bytes,
            )
            chunk_map = {code.name: chunk_code(code) for code in loaded.inputs}
            update_status(f"Parsed {len(loaded.inputs)} input(s)")
            return loaded, chunk_map

        loaded, chunk_map = _run_with_cat_loader(
            do_read,
            initial_status=f"Inspecting {target}…",
            min_duration=2.0,
            show_banner=False,
            allow_skip_when_done=True,
            scene_fn=scan_scene,
            busy_hint="inspecting inputs & chunks…",
            done_hint="press any key to view results",
        )

        show_chunks = [parsed["show_chunks"]]

        def get_lines() -> list[str]:
            out: list[str] = [
                fg(TEXT_MUTED)
                + "What you can do:  c toggle chunk ranges  ·  ↑/↓ scroll  ·  q back to menu"
                + RESET,
                "",
            ]
            for warn in loaded.warnings:
                out.append(fg(WARN_COL) + f"warning: {warn}" + RESET)
            if loaded.warnings:
                out.append("")
            if not loaded.inputs:
                out.append(fg(ERR_COL) + "No readable inputs found." + RESET)
                return out

            out.append(
                fg(ACCENT_ALT)
                + f"{'input':<40} {'language':<11} {'lines':>6} {'chars':>8} {'chunks':>7}"
                + RESET
            )
            out.append(fg(TEXT_MUTED) + "─" * 76 + RESET)
            for code in loaded.inputs:
                chunks = chunk_map[code.name]
                out.append(
                    f"{code.name[:40]:<40} {code.language:<11} {len(code.lines):>6} "
                    f"{len(code.text):>8} {len(chunks):>7}"
                )
                if show_chunks[0]:
                    for idx, chunk in enumerate(chunks, start=1):
                        out.append(
                            fg(TEXT_DIM)
                            + f"    chunk {idx:<2}  lines {chunk.start_line}-{chunk.end_line}"
                            + RESET
                        )
            out.append("")
            out.append(fg(OK_COL) + f"{len(loaded.inputs)} input(s) ready for analysis." + RESET)
            return out

        def handle_key(key: str, _sess: _TerminalSession):
            if key == "c":
                show_chunks[0] = not show_chunks[0]
                return True, "Showing chunks." if show_chunks[0] else "Chunk list hidden."
            return None

        _scrollable_view(
            session,
            f"Inspect Inputs — {target}",
            get_lines,
            footer_extra="c toggle chunks",
            on_key=handle_key,
        )
        return


def _screen_list_rules(session: _TerminalSession) -> None:
    rows = list_rules()
    query = [""]

    def get_lines() -> list[str]:
        q = query[0].strip().lower()
        lines: list[str] = [
            fg(TEXT_MUTED)
            + "What you can do:  / search rules  ·  c clear filter  ·  ↑/↓ scroll  ·  q back   (tip: add `# nosec` in code to silence a line)"
            + RESET,
        ]
        if q:
            lines.append(fg(ACCENT_ALT) + f"Filter active: {query[0]!r}" + RESET)
        lines.append("")

        shown = 0
        current = None
        for script, description, rule in rows:
            langs = ",".join(rule.languages)
            haystack = f"{script} {description} {rule.id} {rule.severity} {langs} {rule.title} {rule.cwe}".lower()
            if q and q not in haystack:
                continue
            if script != current:
                if current is not None:
                    lines.append("")
                current = script
                lines.append(
                    fg(ACCENT) + "\x1b[1m" + script + RESET + fg(TEXT_DIM) + f"  —  {description}" + RESET
                )
            sev_col = fg(_SEV_RGB.get(rule.severity, TEXT_MAIN))
            cwe = f" ({rule.cwe})" if rule.cwe else ""
            lines.append(
                f"  {fg(ACCENT_ALT)}{rule.id:<8}{RESET} "
                f"{sev_col}{rule.severity:<8}{RESET} "
                f"{fg(TEXT_DIM)}{langs:<12}{RESET} "
                f"{rule.title}{fg(TEXT_MUTED)}{cwe}{RESET}"
            )
            shown += 1

        lines.append("")
        if shown == 0:
            lines.append(fg(WARN_COL) + f"No rules matched {query[0]!r}. Press c to clear filter." + RESET)
        else:
            lines.append(fg(OK_COL) + f"Showing {shown} of {len(rows)} security rules." + RESET)
        return lines

    def handle_key(key: str, sess: _TerminalSession):
        if key == "/":
            term = _prompt_line(
                sess,
                "Filter Security Rules",
                "Keyword, severity, language, or CWE",
                default=query[0],
                guide_lines=[
                    fg(ACCENT) + "What you can type:" + RESET,
                    _cmd_line("sql / eval / crypto", "Match rule titles, scripts, or descriptions", 24),
                    _cmd_line("critical / high", "Filter by severity level", 24),
                    _cmd_line("python / c / php", "Filter by target language", 24),
                    _cmd_line("CWE-89", "Filter by CWE identifier", 24),
                ],
            )
            clear()
            if term is None:
                return False, "Filter unchanged."
            query[0] = term
            return True, f"Filtered rules by {term!r}."
        if key == "c" and query[0]:
            query[0] = ""
            return True, "Cleared rule filter."
        return None

    _scrollable_view(
        session,
        "Security Rules",
        get_lines,
        footer_extra="/ filter · c clear",
        on_key=handle_key,
    )


def _screen_controls(session: _TerminalSession) -> None:
    lines = [
        fg(ACCENT) + "\x1b[1mMenu Navigation" + RESET,
        "  ↑ / ↓ or j / k    Move selection",
        "  ← / →             Cycle inline setting values",
        "  Enter / Space     Select highlighted item",
        "  1 – 6             Jump straight to menu item",
        "  q / Esc           Quit (or go back)",
        "",
        fg(ACCENT) + "\x1b[1mScan & Inspect Commands" + RESET,
        "  <path> [path2]    Scan or inspect files/folders (Enter uses default)",
        "  --min-severity    Filter findings: info, low, medium, high, critical",
        "  --format          Output format: text or json",
        "  --language        Force language (python, javascript, c, php, ...)",
        "  --max-kb          Skip files larger than N kilobytes",
        "  --config <file>   Apply an explicit JSON policy to a path scan",
        "  --fail-on <level> Show an informational gate result",
        "  --no-color        Disable report colors",
        "  --output <file>   Save scan report directly to a file",
        "  ls [folder]       List available folders and source files",
        "  back / q          Return to main menu",
        "",
        fg(ACCENT) + "\x1b[1mReport & Rule Viewers" + RESET,
        "  ↑ / ↓ or j / k    Scroll line by line",
        "  PgUp / PgDn       Scroll page by page (or u / d / Space)",
        "  g / G             Jump to top / bottom",
        "  s / f             Save report / Toggle Text or JSON (in Scan Results)",
        "  / / c             Filter rules / Clear filter (in Security Rules)",
        "",
        fg(ACCENT) + "\x1b[1mCLI Quick Reference" + RESET,
        "  python main.py                        Launch this Script Kitty menu",
        "  python main.py read samples --chunks  Inspect inputs & chunks",
        "  python main.py rules samples          Run security scan from CLI",
        "  python main.py rules --list-rules     List every security rule",
    ]
    _scrollable_view(session, "Controls & Help", lambda: lines)


def _screen_settings(session: _TerminalSession, state: MenuState) -> None:
    sel = 0
    t = 0.0
    fps = 24
    last = time.time()
    prev_size = shutil.get_terminal_size()
    clear()

    setting_help = [
        "Hide findings below this severity (←/→ or Enter to cycle: info → critical)",
        "Default report view format (←/→ or Enter to toggle: text or json)",
        "Override automatic file-extension language detection (←/→ or Enter to cycle)",
        "Skip files larger than this size limit when scanning (←/→ or Enter to cycle)",
        "Open the full keyboard shortcuts, typed commands, and CLI reference",
        "Return to the Script Kitty main menu",
    ]

    def activate(idx: int, step: int = 1) -> bool:
        if idx == 0:
            state.min_severity = (state.min_severity + step) % len(SEVERITIES)
        elif idx == 1:
            state.report_format = (state.report_format + step) % 2
        elif idx == 2:
            state.language = (state.language + step) % len(_LANGUAGES)
        elif idx == 3:
            state.max_kb = (state.max_kb + step) % len(_MAX_KB_PRESETS)
        elif idx == 4:
            _screen_controls(session)
            clear()
        elif idx == 5:
            return True
        return False

    while True:
        cols, rows = shutil.get_terminal_size()
        if (cols, rows) != prev_size:
            clear()
            prev_size = (cols, rows)

        items = [
            f"Min severity     ◂ {state.severity_name} ▸",
            f"Report format    ◂ {state.format_name} ▸",
            f"Force language   ◂ {state.language_label} ▸",
            f"Max file size    ◂ {state.max_kb_label} ▸",
            "Controls & help",
            "Back to menu",
        ]
        n = len(items)
        show_cat = rows >= 25 and cols >= W

        out: list[str] = [""]
        heading = "SCAN SETTINGS"
        out.append(pad_for(len(heading), cols) + fg(ACCENT) + "\x1b[1m" + heading + RESET)
        sub = "configure defaults for code scanning and reports"
        out.append(pad_for(len(sub), cols) + fg(TEXT_DIM) + sub + RESET)
        if rows >= 27:
            out.append("")
        if show_cat:
            out.extend(render(scene(t), cols))
            if rows >= 26:
                out.append("")

        mp = pad_for(42, cols)
        for i, text in enumerate(items):
            if i == sel:
                out.append(mp + fg(ACCENT) + "\x1b[1m ▶ %d  %s " % (i + 1, text) + RESET)
            else:
                out.append(mp + fg(TEXT_MAIN) + "   %d  %s" % (i + 1, text) + RESET)
        if rows >= 27:
            out.append("")
        desc = setting_help[sel]
        out.append(pad_for(min(len(desc), cols - 2), cols) + fg(TEXT_DIM) + _clip_ansi(desc, cols - 2) + RESET)
        foot = "↑/↓ move · ←/→ change · enter select · q back"
        out.append(pad_for(len(foot), cols) + fg(TEXT_MUTED) + foot + RESET)

        paint_frame(out)
        key = read_key(1.0 / fps)
        now = time.time()
        t += now - last
        last = now

        if key is None:
            continue
        if key in ("up", "k"):
            sel = (sel - 1) % n
        elif key in ("down", "j"):
            sel = (sel + 1) % n
        elif key in ("right", "l") and sel in (0, 1, 2, 3):
            activate(sel, 1)
        elif key in ("left", "h") and sel in (0, 1, 2, 3):
            activate(sel, -1)
        elif key in ("enter", " "):
            if activate(sel, 1):
                return
        elif key and len(key) == 1 and key in "123456":
            sel = int(key) - 1
            if activate(sel, 1):
                return
        elif key in ("q", "esc"):
            return


# --------------------------------------------------------------------------
# Main menu loop & entry point
# --------------------------------------------------------------------------
def _menu_loop(session: _TerminalSession, state: MenuState, rule_stats: tuple[int, int]) -> None:
    sel = 0
    t = 0.0
    fps = 24
    last = time.time()
    prev_size = shutil.get_terminal_size()
    clear()

    menu_help = [
        "Type file/folder paths + flags (--min-severity, --format, --output, ls) to scan",
        "Paste or type a code snippet directly and finish with END to scan it",
        "Inspect detected languages, line counts, and review chunks for files/folders",
        "Browse and search all active security rules, severities, and CWEs",
        "Adjust default severity filter, report format, forced language, and max size",
        "Exit Script Kitty",
    ]

    def activate(idx: int) -> bool:
        if idx == 0:
            _screen_scan_path(session, state)
            clear()
        elif idx == 1:
            _screen_paste_scan(session, state)
            clear()
        elif idx == 2:
            _screen_inspect_inputs(session, state)
            clear()
        elif idx == 3:
            _screen_list_rules(session)
            clear()
        elif idx == 4:
            _screen_settings(session, state)
            clear()
        elif idx == 5:
            return True
        return False

    num_scripts, num_rules = rule_stats

    while True:
        cols, rows = shutil.get_terminal_size()
        if (cols, rows) != prev_size:
            clear()
            prev_size = (cols, rows)

        items = [
            "Scan file or folder",
            "Paste & scan code",
            "Inspect inputs (read)",
            f"Browse security rules ({num_rules})",
            f"Scan settings   ◂ {state.severity_name} · {state.format_name} ▸",
            "Quit",
        ]
        n = len(items)
        show_cat = rows >= 24 and cols >= W
        show_banner = rows >= 30 and cols >= 58

        out: list[str] = []
        if show_banner:
            out.append("")
            pad = pad_for(58, cols)
            out.extend(pad + line for line in title_lines())
        else:
            short = "S C R I P T   K I T T Y"
            out.append(pad_for(len(short), cols) + fg(ACCENT) + "\x1b[1m" + short + RESET)

        sub = f"local secure code scanner · {num_scripts} rule scripts · {num_rules} checks"
        out.append(pad_for(len(sub), cols) + fg(TEXT_DIM) + sub + RESET)
        if rows >= 26:
            out.append("")

        if show_cat:
            out.extend(render(scene(t), cols))
            if rows >= 25:
                out.append("")

        mp = pad_for(44, cols)
        for i, text in enumerate(items):
            if i == sel:
                out.append(mp + fg(ACCENT) + "\x1b[1m ▶ %d  %s " % (i + 1, text) + RESET)
            else:
                out.append(mp + fg(TEXT_MAIN) + "   %d  %s" % (i + 1, text) + RESET)
        if rows >= 27:
            out.append("")
        desc = menu_help[sel]
        out.append(pad_for(min(len(desc), cols - 2), cols) + fg(TEXT_DIM) + _clip_ansi(desc, cols - 2) + RESET)
        foot = "↑/↓ move · enter select · ←/→ severity · q quit"
        out.append(pad_for(len(foot), cols) + fg(TEXT_MUTED) + _clip_ansi(foot, cols - 2) + RESET)

        paint_frame(out)
        key = read_key(1.0 / fps)
        now = time.time()
        t += now - last
        last = now

        if key is None:
            continue
        if key in ("up", "k"):
            sel = (sel - 1) % n
        elif key in ("down", "j"):
            sel = (sel + 1) % n
        elif key in ("right", "l") and sel == 4:
            state.min_severity = (state.min_severity + 1) % len(SEVERITIES)
        elif key in ("left", "h") and sel == 4:
            state.min_severity = (state.min_severity - 1) % len(SEVERITIES)
        elif key in ("enter", " "):
            if activate(sel):
                return
        elif key and len(key) == 1 and key in "123456":
            sel = int(key) - 1
            if activate(sel):
                return
        elif key in ("q", "esc"):
            return


def run_menu(skip_intro: bool = False) -> int:
    """Launch the Script Kitty interactive terminal menu."""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Script Kitty menu requires an interactive terminal window.", file=sys.stderr)
        print("Tip: run `python main.py rules <path>` or `python main.py --help` in scripts/pipes.",
              file=sys.stderr)
        return 2

    state = MenuState()
    session = _TerminalSession()
    session.enter()
    try:
        if skip_intro:
            modules = load_rules()
            stats = (len(modules), sum(len(mod.RULES) for mod in modules))
        else:
            stats = _startup_loading()
        _menu_loop(session, state, stats)
    except KeyboardInterrupt:
        pass
    finally:
        session.exit()

    print("Bye! =^..^=")
    return 0
