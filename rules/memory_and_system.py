"""Memory safety, archive traversal (Zip Slip), shell script safety, and multi-language unsafe sinks."""
from __future__ import annotations

import re

from core.models import CodeInput, Finding

from .base import C, GO, JAVA, JS, PHP, PY, RUBY, RUST, SHELL, SUPPRESSION, Rule, is_comment, make_finding, run_rules

NAME = "memory_and_system"
DESCRIPTION = "C/C++ memory bugs, Zip Slip archive extraction, unsafe file uploads, Shell/Java/Go/Ruby security sinks"

RULES = [
    Rule(
        id="MEM001", title="Stack overflow risk via alloca()", severity="high", cwe="CWE-770", languages=C,
        pattern=r"""(?<![\w.>:])(?:alloca|_alloca)\s*\(""",
        message="alloca() allocates on the stack without failure reporting; large or attacker-controlled sizes crash or corrupt memory.",
        recommendation="Use heap allocation (malloc/calloc) with bounds checking and a matching free().",
    ),
    Rule(
        id="MEM002", title="Integer overflow risk in malloc() size calculation", severity="medium",
        cwe="CWE-190", languages=C,
        pattern=r"""(?<![\w.>:])malloc\s*\([^)]*\*[^)]*\)""",
        message="Multiplying inside malloc(n * size) can overflow to a tiny allocation, causing a heap buffer overflow.",
        recommendation="Use calloc(n, size) or explicitly check for multiplication overflow before calling malloc().",
    ),
    Rule(
        id="MEM003", title="sscanf() with unbounded %s specifier", severity="high", cwe="CWE-120", languages=C,
        pattern=r"""(?<![\w.>:])sscanf\s*\(.*"[^"]*%s""",
        message="sscanf() with %s does not bound the number of bytes written and can overflow the target buffer.",
        recommendation='Always specify a maximum field width (e.g. "%63s") matching buffer_size - 1.',
    ),
    Rule(
        id="MEM004", title="Unsafe numeric conversion (atoi/atol/atof)", severity="low", cwe="CWE-20",
        languages=C,
        pattern=r"""(?<![\w.>:])(?:atoi|atol|atoll|atof)\s*\(""",
        message="atoi()/atol()/atof() cannot report overflow or invalid input and invoke undefined behavior on overflow.",
        recommendation="Use strtol()/strtoll()/strtod() and check errno and endptr.",
    ),
    Rule(
        id="MEM005", title="Potential use-after-free (pointer not cleared after free)", severity="medium",
        cwe="CWE-416", languages=C,
        pattern="",  # multi-line check, see _use_after_free_risk
        message="A pointer freed with free() is referenced again nearby without being reassigned or checked.",
        recommendation="Set pointers to NULL immediately after free() and avoid reusing freed memory.",
    ),
    Rule(
        id="MEM006", title="Zip Slip / unsafe archive extraction", severity="high", cwe="CWE-22",
        languages=PY + JS + JAVA + GO,
        pattern=(r"""\btarfile\.open\b.*\.extractall\s*\(|\.\bextractall\s*\((?!.*filter\s*=\s*["'](?:data|tar)["'])"""
                 r"""|\b(?:unzipper\.Extract|AdmZip\([^)]*\)\.extractAllTo)\s*\("""),
        message="Extracting untrusted tar/zip archives without validating member paths allows '../' writes outside the target directory.",
        recommendation="In Python 3.12+ pass filter='data' to tar.extractall(); otherwise validate every member's resolved path stays inside the destination.",
    ),
    Rule(
        id="MEM007", title="Java unsafe deserialization (ObjectInputStream / XMLDecoder / XStream)",
        severity="critical", cwe="CWE-502", languages=JAVA,
        pattern=r"""\b(?:ObjectInputStream|XMLDecoder)\s*\(|\.readObject\s*\(\s*\)|\bnew\s+XStream\s*\(""",
        message="Deserializing untrusted Java streams or XMLDecoder payloads frequently leads to remote code execution.",
        recommendation="Use JSON/Protobuf or configure an ObjectInputFilter / XStream allow-list.",
    ),
    Rule(
        id="MEM008", title="Ruby unsafe deserialization or dynamic code execution", severity="critical",
        cwe="CWE-502", languages=RUBY,
        pattern=(r"""\b(?:Marshal|YAML)\.load\s*\(|\b(?:eval|instance_eval|class_eval|module_eval)\s*\("""
                 r"""|\.(?:send|public_send|constantize)\s*\(.*\bparams\b"""),
        exclude=r"""YAML\.safe_load""",
        message="Marshal.load, YAML.load, eval, and untrusted send/constantize can execute arbitrary Ruby code.",
        recommendation="Use JSON.parse or YAML.safe_load, and map dynamic actions via an explicit allow-list.",
    ),
    Rule(
        id="MEM009", title="Shell script remote pipe-to-shell or eval injection", severity="high",
        cwe="CWE-78", languages=SHELL,
        pattern=(r"""\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b"""
                 r"""|^\s*eval\s+["']?\$|\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+\$(?!\{?["'])"""),
        message="Piping remote scripts straight to a shell, running eval on variables, or unquoted rm -rf can execute arbitrary commands or wipe paths.",
        recommendation="Download and verify script checksums before running, avoid eval, and always quote shell variables (\"$var\").",
    ),
    Rule(
        id="MEM010", title="Dynamic module import from request input", severity="high", cwe="CWE-94",
        languages=PY + JS,
        pattern=(r"""\b(?:__import__|importlib\.import_module)\s*\(.*\brequest\."""
                 r"""|\brequire\s*\(\s*(?:req\.|`[^`]*\$\{)"""),
        message="Loading modules named by user input lets attackers execute unintended modules or traverse paths.",
        recommendation="Map allowed module names via a static dictionary instead of passing user input to import/require.",
    ),
    Rule(
        id="MEM011", title="Go unsafe HTML bypass or unsafe.Pointer usage", severity="medium", cwe="CWE-79",
        languages=GO,
        pattern=r"""\btemplate\.(?:HTML|JS|CSS|URL|HTMLAttr)\s*\(|\bunsafe\.Pointer\s*\(""",
        message="template.HTML/JS bypasses Go's contextual autoescaping (XSS), and unsafe.Pointer bypasses Go memory safety.",
        recommendation="Let html/template escape values automatically and avoid unsafe.Pointer unless strictly necessary and audited.",
    ),
    Rule(
        id="MEM012", title="Unvalidated file upload saved using client filename", severity="high",
        cwe="CWE-434", languages=PY + PHP + JS,
        pattern=(r"""\bmove_uploaded_file\s*\([^)]*\$_FILES"""
                 r"""|\.save\s*\([^)]*\bfilename\b(?!.*secure_filename)"""),
        exclude=r"""secure_filename|path\.basename|basename\(""",
        message="Saving uploaded files with client-supplied names without validation enables path traversal or web-shell upload.",
        recommendation="Sanitize with secure_filename() or generate random UUID filenames, validate file type, and store outside the web root.",
    ),
    Rule(
        id="MEM013", title="Rust unsafe block or function", severity="low", cwe="CWE-119", languages=RUST,
        pattern=r"""\bunsafe\s*\{|\bunsafe\s+(?:fn|impl)\b""",
        message="The compiler cannot verify memory safety here.",
        recommendation="Keep unsafe code small, document the invariant with a SAFETY comment and test it with Miri.",
    ),
    Rule(
        id="MEM014", title="Rust unchecked memory operation", severity="medium", cwe="CWE-119", languages=RUST,
        pattern=r"""\b(?:mem::)?transmute(?:_copy)?\s*(?:::<.*>)?\s*\(|\bget_unchecked(?:_mut)?\s*\(|\bfrom_(?:utf8_unchecked(?:_mut)?|raw_parts(?:_mut)?)\s*\(|\.set_len\s*\([^)]*\)\s*;|\bmem::uninitialized\b|\bunwrap_unchecked\s*\(""",
        message="This operation skips safety checks; a wrong assumption is undefined behaviour.",
        recommendation="Use the checked equivalent, or prove and document the invariant.",
    ),
    Rule(
        id="MEM015", title="Rust archive entry path used without validation", severity="high", cwe="CWE-22", languages=RUST,
        pattern=r"""\.join\s*\(\s*&?\w*(?:file|entry)\.(?:name|path)\s*\(|\bentry\.unpack\s*\(""",
        exclude=r"""enclosed_name|unpack_in""",
        message="An entry path such as ../x can write outside the destination (Zip Slip).",
        recommendation="Use zip's enclosed_name() or tar's unpack_in().",
    ),
    Rule(
        id="MEM016", title="Rust file path built from external input", severity="medium", cwe="CWE-22", languages=RUST,
        pattern=r"""(?:\bFile::(?:open|create)|\bNamedFile::open(?:_async)?|\bfs::(?:read|read_to_string|write|remove_file|remove_dir_all))\s*\(.*(?:format!\s*\(|\b(?:params|query|payload|form)\.\w+|\bmatch_info\s*\(|\benv::args)""",
        exclude=r"""file_name\s*\(\s*\)""",
        message="A path built at runtime may allow ../ traversal if any part is user input.",
        recommendation="Canonicalize the path and confirm it starts_with() the allowed base directory.",
    ),
]

_FREE_RE = re.compile(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;")


def _rule(rule_id: str) -> Rule:
    return next(r for r in RULES if r.id == rule_id)


def _use_after_free_risk(code: CodeInput) -> list[Finding]:
    """Flag C/C++ pointers used shortly after free(ptr) without reassignment or NULLing."""
    if code.language not in ("c", "cpp", "unknown"):
        return []
    lines = code.lines
    findings: list[Finding] = []
    for idx, line in enumerate(lines):
        if is_comment(line, "c") or SUPPRESSION.search(line):
            continue
        match = _FREE_RE.search(line)
        if not match:
            continue
        var = match.group(1)
        assign_re = re.compile(rf"\b{re.escape(var)}\s*=")
        use_re = re.compile(rf"\b{re.escape(var)}\b")
        # Inspect up to the next 8 non-empty lines within the same block
        checked = 0
        for follow_idx in range(idx + 1, len(lines)):
            text = lines[follow_idx].strip()
            if not text or is_comment(text, "c"):
                continue
            if text.startswith("}") or text.startswith("return"):
                break
            if assign_re.search(text):
                break  # pointer was nulled or reassigned safely
            if use_re.search(text) and not SUPPRESSION.search(text):
                findings.append(make_finding(_rule("MEM005"), code, follow_idx + 1, lines[follow_idx]))
                break
            checked += 1
            if checked >= 8:
                break
    return findings


def check(code: CodeInput) -> list[Finding]:
    simple_rules = [r for r in RULES if r.pattern]
    return run_rules(code, simple_rules) + _use_after_free_risk(code)
