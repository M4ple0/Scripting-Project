"""Web and browser vulnerabilities: SSRF, open redirect, XSS sinks, cookies, CORS, prototype pollution."""
from __future__ import annotations

from core.models import CodeInput, Finding

from .base import ANY, GO, JAVA, JS, PHP, PY, RUBY, RUST, Rule, run_rules

NAME = "web_vulnerabilities"
DESCRIPTION = "SSRF, open redirects, XSS/template sinks, insecure cookies, CORS+credentials, prototype pollution, mass assignment"

_REQ_PY = r"""\brequest\.(?:args|form|values|json|data|GET|POST|query_params|cookies|headers)\b"""
_REQ_JS = r"""\breq\.(?:query|params|body|headers|cookies)\b"""
_REQ_PHP = r"""\$_(?:GET|POST|REQUEST|COOKIE)"""
# Rust has no single request object; these are the usual extractor variable names.
_REQ_RS = r"""(?:\b(?:params|query|payload|form)\.\w+|\bmatch_info\s*\(|\bquery_string\s*\()"""

RULES = [
    Rule(
        id="WEB001", title="Open redirect with request input", severity="medium", cwe="CWE-601",
        languages=PY + JS + PHP + JAVA + GO + RUBY,
        pattern=(r"""(?:\bredirect|\bHttpResponseRedirect|\bres\.redirect|\bhttp\.Redirect|\bsendRedirect|\bredirect_to)\s*\(.*"""
                 r"""(?:""" + _REQ_PY + r"""|""" + _REQ_JS + r"""|\bparams\[|\brequest\.getParameter)"""
                 r"""|\bheader\s*\(\s*["']Location:\s*["']?\s*\.\s*""" + _REQ_PHP),
        message="Redirecting to a URL controlled by request parameters enables phishing and token theft.",
        recommendation="Allow only relative paths or validate the destination host against a strict allow-list.",
    ),
    Rule(
        id="WEB002", title="Server-Side Request Forgery (SSRF) via request input", severity="high",
        cwe="CWE-918", languages=PY + JS + PHP + GO + JAVA,
        pattern=(r"""(?:\b(?:requests|httpx)\.(?:get|post|put|delete|head|patch|request)|\burllib\.request\.urlopen"""
                 r"""|\bfetch|\baxios\.(?:get|post|put|delete|request)|\bhttp\.(?:Get|Post)|\bfile_get_contents|\bcurl_setopt)\s*\(.*"""
                 r"""(?:""" + _REQ_PY + r"""|""" + _REQ_JS + r"""|""" + _REQ_PHP + r"""|\br\.URL\.Query|\brequest\.getParameter)"""),
        message="Making an outbound HTTP request to a user-controlled URL can reach internal services or cloud metadata.",
        recommendation="Validate URLs against an explicit host/scheme allow-list and block private/loopback/metadata IP ranges.",
    ),
    Rule(
        id="WEB003", title="Frontend framework raw HTML sink (XSS)", severity="high", cwe="CWE-79",
        languages=JS,
        pattern=(r"""\bdangerouslySetInnerHTML\b|\bv-html\s*=|\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\("""
                 r"""|\binsertAdjacentHTML\s*\(|\$\([^)]*\)\.html\s*\("""),
        exclude=r"""DOMPurify\.sanitize""",
        message="Inserting unescaped HTML directly into the DOM allows cross-site scripting (XSS).",
        recommendation="Render plain text or sanitize HTML with DOMPurify before inserting into the DOM.",
    ),
    Rule(
        id="WEB004", title="Express response echoes request input directly (reflected XSS)", severity="medium",
        cwe="CWE-79", languages=JS,
        pattern=r"""\bres\.(?:send|write|end)\s*\(.*(?:`[^`]*\$\{[^}]*req\.|["'][^"']*<[^"']*["']\s*\+.*req\.|\breq\.(?:query|params|body)\b)""",
        exclude=r"""res\.json|escapeHtml|encodeURIComponent|DOMPurify|validator\.""",
        message="Sending raw request parameters directly in an HTML/text response can lead to reflected XSS.",
        recommendation="Return structured JSON (res.json) or HTML-escape untrusted values before rendering.",
    ),
    Rule(
        id="WEB005", title="Prototype pollution risk", severity="high", cwe="CWE-1321", languages=JS,
        pattern=(r"""\[["']__proto__["']\]|\.__proto__\b|\[["']constructor["']\]\s*\[["']prototype["']\]"""
                 r"""|\b(?:Object\.assign|_\.merge|_\.defaultsDeep|deepmerge)\s*\([^,]+,\s*req\.(?:body|query|params)"""),
        message="Merging unvalidated user objects or writing __proto__/constructor.prototype can pollute Object.prototype.",
        recommendation="Validate keys with an allow-list, reject '__proto__'/'constructor'/'prototype', or use Object.create(null).",
    ),
    Rule(
        id="WEB006", title="Insecure session or authentication cookie flag", severity="medium", cwe="CWE-614",
        languages=PY + JS + PHP + JAVA + GO,
        pattern=(r"""(?i)\bSESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False\b"""
                 r"""|\b(?:set_cookie|res\.cookie|setcookie)\s*\(.*(?:\b(?:httponly|httpOnly|secure)\s*[:=]\s*false\b|samesite\s*[:=]\s*["']none["'])"""
                 r"""|\bHttpOnly\s*:\s*false\b|\bSecure\s*:\s*false\b"""),
        message="Cookies missing Secure, HttpOnly, or strict SameSite flags can be stolen via XSS, MITM, or CSRF.",
        recommendation="Set Secure=True, HttpOnly=True, and SameSite='Lax' or 'Strict' on session cookies.",
    ),
    Rule(
        id="WEB007", title="Wildcard CORS combined with credentials", severity="high", cwe="CWE-942",
        languages=ANY,
        pattern=(r"""(?i)(?:origin\s*[:=]\s*["']\*["'].*credentials\s*[:=]\s*true|credentials\s*[:=]\s*true.*origin\s*[:=]\s*["']\*["']"""
                 r"""|allow_origins\s*=\s*\[\s*["']\*["'].*allow_credentials\s*=\s*True"""
                 r"""|supports_credentials\s*=\s*True.*origins?\s*=\s*["']\*["'])"""),
        message="Allowing credentials alongside wildcard or reflected origins lets malicious websites read authenticated API responses.",
        recommendation="Restrict allowed origins to an explicit allow-list whenever credentials are enabled.",
    ),
    Rule(
        id="WEB008", title="Template autoescaping disabled or raw HTML marked safe", severity="high",
        cwe="CWE-79", languages=PY + JS,
        pattern=(r"""\bautoescape\s*=\s*False\b|\{%\s*autoescape\s+off\s*%\}"""
                 r"""|\bmark_safe\s*\(.*(?:\+|%|\.format\s*\(|\bf["']|request\.)"""
                 r"""|\bHandlebars\.SafeString\s*\("""),
        message="Disabling autoescaping or marking dynamic strings as safe HTML exposes templates to XSS.",
        recommendation="Keep autoescaping enabled and pass untrusted data as normal template variables.",
    ),
    Rule(
        id="WEB009", title="postMessage() sent to wildcard '*' targetOrigin", severity="medium", cwe="CWE-345",
        languages=JS,
        pattern=r"""\.postMessage\s*\([^,]+,\s*["']\*["']\s*\)""",
        message="Using '*' as targetOrigin lets any embedded or parent origin receive sensitive postMessage payloads.",
        recommendation="Always specify the exact expected origin (e.g. 'https://app.example.com') in postMessage().",
    ),
    Rule(
        id="WEB010", title="Clickjacking protection disabled", severity="low", cwe="CWE-1021", languages=ANY,
        pattern=r"""(?i)X-Frame-Options["']?\s*[:=,]\s*["']ALLOWALL["']|@xframe_options_exempt\b""",
        message="Allowing arbitrary framing lets attackers overlay invisible frames to trick users into clicking actions.",
        recommendation="Use Content-Security-Policy frame-ancestors 'self' (or 'none') and X-Frame-Options: DENY/SAMEORIGIN.",
    ),
    Rule(
        id="WEB011", title="HTTP response header built from request input (CRLF / header injection)",
        severity="medium", cwe="CWE-113", languages=PY + JS + PHP + JAVA + GO,
        pattern=(r"""(?:\bres\.(?:setHeader|header)|\bresponse\.headers\[[^\]]+\]\s*=|\bheader\s*\()[^;\n]*"""
                 r"""(?:""" + _REQ_PY + r"""|""" + _REQ_JS + r"""|""" + _REQ_PHP + r""")"""),
        message="Putting unvalidated request input into HTTP headers can allow header or CRLF response splitting.",
        recommendation="Strip CR/LF characters and validate header values against a strict allow-list.",
    ),
    Rule(
        id="WEB012", title="Mass assignment from raw request payload", severity="medium", cwe="CWE-915",
        languages=PY + JS + RUBY + PHP,
        pattern=(r"""\.(?:create|update|insert|bulk_create)\s*\(\s*(?:\*\*\s*request\.(?:data|json|form|POST|GET)|req\.body\s*\))"""
                 r"""|\bparams\.permit!(?!\w)|\bModel::unguard\s*\("""),
        message="Passing raw request fields straight into a model lets attackers overwrite sensitive columns (e.g. is_admin, role).",
        recommendation="Explicitly allow-list editable fields using a schema, DTO, or strong parameters.",
    ),
    Rule(
        id="WEB013", title="Rust open redirect with request input", severity="medium", cwe="CWE-601", languages=RUST,
        pattern=r"""\bRedirect::(?:to|temporary|permanent|found|see_other)\s*\(.*""" + _REQ_RS + r"""|\bLOCATION\s*,.*""" + _REQ_RS + r"""""",
        message="A request parameter chooses the redirect destination.",
        recommendation="Allow only relative paths or an explicit list of hosts.",
    ),
    Rule(
        id="WEB014", title="Rust SSRF via request input", severity="high", cwe="CWE-918", languages=RUST,
        pattern=r"""(?:\breqwest::(?:blocking::)?get|\bclient\s*\.\s*(?:get|post|put|delete|patch|head))\s*\(.*""" + _REQ_RS + r"""""",
        message="A request parameter chooses the address the server connects to.",
        recommendation="Check scheme and host against an allow-list and block private address ranges.",
    ),
    Rule(
        id="WEB015", title="Rust HTML built from dynamic text (XSS)", severity="high", cwe="CWE-79", languages=RUST,
        pattern=r"""\bHtml\s*\(\s*format!|\bPreEscaped\s*\(\s*(?!")|\.content_type\s*\(\s*"text/html[^"]*"\s*\)\s*\.body\s*\(\s*format!""",
        message="Text is placed into HTML without escaping.",
        recommendation="Use a template engine that escapes by default, such as askama or maud.",
    ),
    Rule(
        id="WEB016", title="Rust insecure cookie flag", severity="medium", cwe="CWE-614", languages=RUST,
        pattern=r"""\.(?:secure|http_only)\s*\(\s*false\s*\)|\.same_site\s*\(\s*(?:\w+::)*SameSite::None\s*\)""",
        message="The cookie can be stolen or sent cross-site.",
        recommendation="Set .secure(true), .http_only(true) and SameSite::Lax or Strict.",
    ),
    Rule(
        id="WEB017", title="Rust CORS reflects any origin with credentials", severity="high", cwe="CWE-942", languages=RUST,
        pattern=r"""\bCorsLayer::very_permissive\s*\(|\bCors::permissive\s*\(\s*\)\s*\.supports_credentials""",
        message="Any website can read authenticated responses.",
        recommendation="Allow only listed origins when credentials are enabled.",
    ),
]


def check(code: CodeInput) -> list[Finding]:
    return run_rules(code, RULES)
