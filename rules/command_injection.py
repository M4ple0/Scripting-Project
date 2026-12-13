"""OS command injection: shell commands built from variable data."""
from __future__ import annotations

import re

from core.models import CodeInput, Finding

from .base import C, GO, JAVA, JS, PHP, PY, RUBY, RUST, SUPPRESSION, Rule, is_comment, make_finding, run_rules

NAME = "command_injection"
DESCRIPTION = "Shell commands that include variable or user-controlled text"

RULES = [
    Rule(
        id="CMD001", title="os.system / os.popen with a dynamic command", severity="high",
        cwe="CWE-78", languages=PY,
        pattern=r"""\bos\.(?:system|popen)\s*\(\s*(?!["'][^"'{%]*["']\s*\))""",
        message="A shell command is built from non-constant text, so crafted input can run extra commands.",
        recommendation="Use subprocess.run([...]) with a list of arguments and no shell, and validate the input.",
    ),
    Rule(
        id="CMD002", title="subprocess with shell=True", severity="high", cwe="CWE-78", languages=PY,
        pattern=(r"""\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(.*\bshell\s*=\s*True"""
                 r"""|\bsubprocess\.(?:getoutput|getstatusoutput)\s*\("""),
        message="The command runs through a shell, which interprets characters such as ; | and $().",
        recommendation="Pass the command as a list and leave shell=False.",
    ),
    Rule(
        id="CMD003", title="Node exec() with a dynamic command", severity="high", cwe="CWE-78", languages=JS,
        pattern=(r"""(?:(?<![\w.])|child_process\.)(?:exec|execSync)\s*\(\s*"""
                 r"""(?:`[^`]*\$\{|["'][^"']*["']\s*\+|[A-Za-z_]\w*\s*[,)])"""),
        message="exec() runs its argument in a shell and the command is built from variables.",
        recommendation="Use execFile() or spawn() with an argument array.",
    ),
    Rule(
        id="CMD004", title="PHP shell function with request data", severity="high", cwe="CWE-78", languages=PHP,
        pattern=(r"""(?<![\w>$:])(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(.*"""
                 r"""(?:\$_(?:GET|POST|REQUEST|COOKIE)|["']\s*\.\s*\$)"""),
        message="A shell command includes request data or concatenated variables.",
        recommendation="Avoid shell calls; if unavoidable, validate against an allow-list and use escapeshellarg().",
    ),
    Rule(
        id="CMD005", title="system()/popen() with a non-literal command", severity="high", cwe="CWE-78",
        languages=C,
        pattern=r"""(?<![\w.>:])(?:system|popen)\s*\(\s*(?!")""",
        message="A shell command is passed to system()/popen() as a variable.",
        recommendation="Use execve()/execvp() with an argument vector and validate every argument.",
    ),
    Rule(
        id="CMD006", title="Node spawn/execFile with shell: true", severity="high", cwe="CWE-78",
        languages=JS,
        pattern=r"""\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(.*\bshell\s*:\s*(?:true|["'][^"']+["'])""",
        message="Enabling shell mode in spawn/execFile exposes arguments to shell metacharacter injection.",
        recommendation="Keep shell: false (the default) and pass command arguments as an array.",
    ),
    Rule(
        id="CMD007", title="Python pty.spawn / os.exec* / os.spawn* with dynamic input", severity="high",
        cwe="CWE-78", languages=PY,
        pattern=r"""\b(?:pty\.spawn|os\.(?:execl|execle|execlp|execlpe|execv|execve|execvp|execvpe|spawnl|spawnlp|spawnv|spawnvp))\s*\(\s*(?!["'][^"'{%]*["']\s*\))""",
        message="Process execution with dynamic arguments can let attackers control the binary or flags.",
        recommendation="Validate executable paths against an allow-list and use subprocess.run([...], shell=False).",
    ),
    Rule(
        id="CMD008", title="Java / Go / Ruby shell command execution with dynamic data", severity="high",
        cwe="CWE-78", languages=JAVA + GO + RUBY,
        pattern=(r"""\bRuntime\.getRuntime\(\)\.exec\s*\(.*(?:\+|[A-Za-z_]\w*\s*\))"""
                 r"""|\bexec\.Command\s*\(\s*["'](?:sh|bash|cmd|powershell)["']\s*,\s*["'](?:-c|/c)["']"""
                 r"""|\b(?:system|exec)\s*\(\s*"[^"]*#\{|`[^`]*#\{"""),
        message="Executing commands through a shell or concatenated string allows arbitrary command injection.",
        recommendation="Invoke executables directly with separate argument arrays and validate untrusted inputs.",
    ),
    Rule(
        id="CMD009", title="Rust shell invoked with a dynamic command", severity="high", cwe="CWE-78", languages=RUST,
        pattern="",
        message="A shell runs a command built from non-constant text, so crafted input can run extra commands.",
        recommendation="Call the program directly with Command::new(program).args([...]) and validate the input.",
    ),
    Rule(
        id="CMD010", title="Rust program name taken from external input", severity="high", cwe="CWE-78", languages=RUST,
        pattern=r"""\bCommand::new\s*\(\s*&?(?:params|query|payload|form|input|user_\w+|req\b|env::args)""",
        message="Input that a user controls chooses which program is executed.",
        recommendation="Map user choices to a fixed allow-list of executables.",
    ),
]


_RUST_SHELL = re.compile(r'\bCommand::new\s*\(\s*"(?:/(?:usr/)?bin/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)"\s*\)')
_SHELL_FLAG = re.compile(r'"(?:-c|/[cC]|-Command)"')
# After the flag: the command is a plain literal only if nothing is computed from it.
_LITERAL_COMMAND = re.compile(r'^\s*(?:\)\s*\.arg\s*\(|,)\s*"(?:[^"\\]|\\.)*"\s*[\])]')


def _rust_shell_commands(code: CodeInput) -> list[Finding]:
    """Follow a builder chain over several lines, as rustfmt usually splits it."""
    if code.language not in ("rust", "unknown"):
        return []
    rule = next(r for r in RULES if r.id == "CMD009")
    lines, findings = code.lines, []
    for index, line in enumerate(lines):
        start = _RUST_SHELL.search(line)
        if not start or is_comment(line, "rust") or SUPPRESSION.search(line):
            continue
        parts = [line[start.start():]]
        for following in lines[index + 1:index + 10]:
            if ";" in parts[-1]:
                break
            if not is_comment(following, "rust"):
                parts.append(following)
        statement = " ".join(part.strip() for part in parts).split(";")[0]
        flag = _SHELL_FLAG.search(statement)
        # With no flag in this statement, args may be added later: not reported.
        if flag and not _LITERAL_COMMAND.match(statement[flag.end():]):
            findings.append(make_finding(rule, code, index + 1, line))
    return findings


def check(code: CodeInput) -> list[Finding]:
    simple_rules = [r for r in RULES if r.pattern]
    return run_rules(code, simple_rules) + _rust_shell_commands(code)
