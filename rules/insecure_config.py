"""Insecure configuration: debug mode, disabled TLS checks, open CORS, loose permissions."""
from __future__ import annotations

from core.models import CodeInput, Finding

from .base import ANY, PY, RUST, Rule, run_rules

NAME = "insecure_config"
DESCRIPTION = "Debug mode, disabled certificate checks, wildcard CORS/hosts, world-writable files, temp files"

RULES = [
    Rule(
        id="CFG001", title="Debug mode enabled", severity="medium", cwe="CWE-489", languages=PY,
        pattern=r"""\bapp\.run\s*\(.*\bdebug\s*=\s*True|^\s*DEBUG\s*=\s*True\b""",
        message="Debug mode exposes stack traces and, in Flask, an interactive console.",
        recommendation="Turn debug off outside development, ideally driven by an environment variable.",
    ),
    Rule(
        id="CFG002", title="TLS certificate verification disabled", severity="high", cwe="CWE-295", languages=ANY,
        pattern=(r"""(?i)\bverify\s*=\s*False\b|_create_unverified_context|\brejectUnauthorized\s*:\s*false"""
                 r"""|\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)|\bInsecureSkipVerify\s*:\s*true"""
                 r"""|\bNODE_TLS_REJECT_UNAUTHORIZED\b.*\b0\b|\bcheck_hostname\s*=\s*False\b|\bCERT_NONE\b"""),
        message="Without certificate checks any attacker on the network path can impersonate the server.",
        recommendation="Keep verification on and add the proper CA bundle if you use a private CA.",
    ),
    Rule(
        id="CFG003", title="Binds to all network interfaces", severity="low", cwe="CWE-1327", languages=ANY,
        pattern=r"""["']0\.0\.0\.0["']""",
        message="The service listens on every interface, which may expose it beyond the intended network.",
        recommendation="Bind to 127.0.0.1 or a specific interface unless public exposure is intended.",
    ),
    Rule(
        id="CFG004", title="Wildcard CORS policy", severity="medium", cwe="CWE-942", languages=ANY,
        pattern=(r"""(?i)Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*|\borigins?\s*:\s*["']\*["']"""
                 r"""|\ballow_origins\s*=\s*\[\s*["']\*["']|\bCORS\s*\(.*\borigins?\s*=\s*["']\*["']"""),
        message="Any website may call this API from a visitor's browser.",
        recommendation="List the specific origins that need access; never combine * with credentials.",
    ),
    Rule(
        id="CFG005", title="World-writable file permissions", severity="medium", cwe="CWE-732", languages=ANY,
        pattern=r"""(?i)\bchmod\s*\(.*\b0?o?(?:777|666)\b|\bchmod\s+(?:-\w+\s+)?(?:777|666)\b""",
        message="Every local user can modify the file or directory.",
        recommendation="Grant the minimum permissions, e.g. 0o600 for files and 0o700 for directories.",
    ),
    Rule(
        id="CFG006", title="Insecure temporary file", severity="medium", cwe="CWE-377", languages=ANY,
        pattern=r"""\b(?:tempfile\.mktemp|tmpnam|tempnam|mktemp)\s*\(""",
        message="The file name is predictable and can be hijacked between creation of the name and use.",
        recommendation="Use tempfile.NamedTemporaryFile / mkstemp (or mkstemp() in C), which create the file atomically.",
    ),
    Rule(
        id="CFG007", title="ALLOWED_HOSTS allows every host", severity="medium", cwe="CWE-16", languages=PY,
        pattern=r"""\bALLOWED_HOSTS\s*=\s*\[\s*["']\*["']""",
        message="Host-header validation is effectively switched off.",
        recommendation="List the real host names of the site.",
    ),
    Rule(
        id="CFG008", title="CSRF protection disabled", severity="medium", cwe="CWE-352", languages=ANY,
        pattern=r"""(?i)@csrf_exempt\b|\bWTF_CSRF_ENABLED\s*=\s*False|\bcsrf\s*:\s*false""",
        message="State-changing requests can be forged from other sites.",
        recommendation="Keep CSRF protection on and exempt only endpoints that use token authentication.",
    ),
    Rule(
        id="CFG009", title="Overly permissive umask or SUID/SGID permissions", severity="high", cwe="CWE-732",
        languages=ANY,
        pattern=r"""\bos\.umask\s*\(\s*0o?0+\s*\)|\bchmod\s*\(.*\b0?o?[2467][0-7]{3}\b|\bchmod\s+[ugoa]*\+[sx]""",
        message="Setting umask(0) or SUID/SGID bits exposes newly created files or grants privilege escalation.",
        recommendation="Use restrictive umasks (e.g. 0o077) and avoid SUID/SGID binaries.",
    ),
    Rule(
        id="CFG010", title="Privileged container or root UID escalation", severity="high", cwe="CWE-250",
        languages=ANY,
        pattern=r"""(?i)\bprivileged\s*[:=]\s*true\b|--privileged\b|\bos\.setuid\s*\(\s*0\s*\)""",
        message="Running containers in privileged mode or switching to UID 0 grants full host-level access.",
        recommendation="Run workloads as a non-root user and drop unnecessary Linux capabilities.",
    ),
    Rule(
        id="CFG011", title="Debug/actuator/GraphiQL endpoint exposed", severity="medium", cwe="CWE-215",
        languages=ANY,
        pattern=(r"""(?i)\bgraphiql\s*[:=]\s*true\b|\bintrospection\s*:\s*true\b"""
                 r"""|management\.endpoints\.web\.exposure\.include\s*=\s*\*"""
                 r"""|\bPROPAGATE_EXCEPTIONS["']?\s*[:=]\s*True"""),
        message="Exposing interactive introspection, actuator, or detailed exception endpoints leaks internal schema and state.",
        recommendation="Disable debug/introspection consoles in production and restrict management endpoints.",
    ),
    Rule(
        id="CFG012", title="Unsafe dynamic linker or import path override", severity="medium", cwe="CWE-426",
        languages=ANY,
        pattern=r"""\b(?:LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES)\b.*(?:request|req\.|input\(|argv|\$_(?:GET|POST))""",
        message="Allowing untrusted input into dynamic loader variables enables arbitrary library hijacking.",
        recommendation="Never populate dynamic loader environment variables from user input.",
    ),
    Rule(
        id="CFG013", title="Rust TLS certificate verification disabled", severity="high", cwe="CWE-295", languages=RUST,
        pattern=r"""\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\b|\bSslVerifyMode::NONE\b|\.dangerous\s*\(\s*\)|\bset_certificate_verifier\s*\(""",
        message="Disabled or custom certificate checks can let an attacker impersonate the server.",
        recommendation="Keep default verification and add your private CA as a root certificate.",
    ),
    Rule(
        id="CFG014", title="Rust server binds to all network interfaces", severity="low", cwe="CWE-1327", languages=RUST,
        pattern=r""""0\.0\.0\.0:\d+"|\(\s*"0\.0\.0\.0"\s*,|\(\s*\[\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*\]\s*,|\bIpv4Addr::UNSPECIFIED\b""",
        message="The service listens on every interface.",
        recommendation="Bind to 127.0.0.1 unless public exposure is intended.",
    ),
    Rule(
        id="CFG015", title="Rust permissive CORS policy", severity="medium", cwe="CWE-942", languages=RUST,
        pattern=r"""\b(?:CorsLayer|Cors)::permissive\s*\(|\.allow_any_origin\s*\(|\.allow_origin\s*\(\s*(?:tower_http::cors::)?Any\b""",
        message="Any website may call this API from a visitor's browser.",
        recommendation="List the specific origins that need access.",
    ),
    Rule(
        id="CFG016", title="Rust world-writable file permissions", severity="medium", cwe="CWE-732", languages=RUST,
        pattern=r"""(?:\bfrom_mode|\bset_mode|\.mode)\s*\(\s*0o[0-7]?[0-7]{2}[2367]\s*\)""",
        message="Every local user can modify the file.",
        recommendation="Use 0o600 for files and 0o700 for directories.",
    ),
    Rule(
        id="CFG017", title="Rust umask(0) or switch to root", severity="high", cwe="CWE-250", languages=RUST,
        pattern=r"""\blibc::(?:umask|setuid|seteuid)\s*\(\s*0\s*\)|\bsetuid\s*\(\s*(?:Uid::from_raw\s*\(\s*0\s*\)|Uid::ROOT)""",
        message="Clearing the umask or switching to UID 0 widens what an attacker can do.",
        recommendation="Use a restrictive umask and run as a non-root user.",
    ),
    Rule(
        id="CFG018", title="Predictable temporary file path", severity="medium", cwe="CWE-377", languages=RUST,
        pattern=r"""\btemp_dir\s*\(\s*\)\s*\.join\s*\(|\b(?:File::create|fs::write)\s*\(\s*"/tmp/""",
        message="A predictable name in a shared directory can be pre-created or symlinked by another user.",
        recommendation="Use the tempfile crate (NamedTempFile or tempdir()).",
    ),
]


def check(code: CodeInput) -> list[Finding]:
    return run_rules(code, RULES)
