"""Injection & parser vulnerabilities: XXE, NoSQL, LDAP, XPath, SSTI, ReDoS, log/CSV/email injection."""
from __future__ import annotations

from core.models import CodeInput, Finding

from .base import ANY, C, GO, JAVA, JS, PHP, PY, RUBY, RUST, SHELL, Rule, run_rules

NAME = "injection_and_xxe"
DESCRIPTION = "XXE parsers, NoSQL/LDAP/XPath/SSTI/email/CSV injection, ReDoS patterns, sensitive data logging"

RULES = [
    Rule(
        id="INJ001", title="Python unsafe XML parser (XXE / billion laughs risk)", severity="high",
        cwe="CWE-611", languages=PY,
        pattern=(r"""\bxml\.(?:etree\.ElementTree|dom\.minidom|dom\.pulldom|sax)\.(?:parse|fromstring|parseString)\s*\("""
                 r"""|\b(?:ET|ElementTree|minidom)\.(?:parse|fromstring|parseString)\s*\("""
                 r"""|\blxml\.etree\.XMLParser\s*\([^)]*resolve_entities\s*=\s*True"""),
        exclude=r"""defusedxml""",
        message="Python's standard XML parsers are vulnerable to XML entity expansion (DoS) and lxml with resolve_entities=True enables XXE.",
        recommendation="Use defusedxml (e.g. defusedxml.ElementTree) or disable DTDs and entity resolution.",
    ),
    Rule(
        id="INJ002", title="PHP XML external entity loading enabled (XXE)", severity="high", cwe="CWE-611",
        languages=PHP,
        pattern=r"""\bLIBXML_NOENT\b|\blibxml_disable_entity_loader\s*\(\s*false\s*\)""",
        message="Enabling external entity substitution in PHP's XML parser allows attackers to read local files or trigger SSRF.",
        recommendation="Remove LIBXML_NOENT and keep external entity loading disabled.",
    ),
    Rule(
        id="INJ003", title="Java XML parser created without XXE hardening", severity="medium", cwe="CWE-611",
        languages=JAVA,
        pattern=r"""\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\(""",
        message="Java XML factories allow DTDs/external entities by default unless explicitly disabled.",
        recommendation="Set feature 'http://apache.org/xml/features/disallow-doctype-decl' to true and disable external entities.",
    ),
    Rule(
        id="INJ004", title="NoSQL injection (MongoDB $where or unsanitized request query)", severity="high",
        cwe="CWE-943", languages=JS + PY + PHP,
        pattern=(r"""["']\$where["']\s*:"""
                 r"""|\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|deleteMany|updateOne|updateMany|aggregate)\s*\(\s*"""
                 r"""(?:req\.(?:body|query|params)|request\.(?:json|get_json\(\)|form|args)|\$_(?:GET|POST|REQUEST))"""),
        message="Passing raw request objects or $where expressions to MongoDB lets attackers inject operators like $ne/$gt or JS code.",
        recommendation="Extract and validate expected scalar fields (e.g. String(req.body.username)) and avoid $where.",
    ),
    Rule(
        id="INJ005", title="LDAP injection via dynamic search filter", severity="high", cwe="CWE-90",
        languages=PY + JS + PHP + JAVA,
        pattern=(r"""(?i)\b(?:search_s|search_ext_s|ldap_search|ldap_list)\s*\([^)]*(?:\+|%|\.format\s*\(|\bf["']|\$\{|\.\s*\$)"""
                 r"""|["']\((?:uid|cn|sAMAccountName|mail|memberOf)\s*=\s*["']\s*(?:\+|\.)"""),
        exclude=r"""escape_filter_chars|ldap_escape""",
        message="Interpolating untrusted input into an LDAP filter lets attackers alter query logic or bypass login checks.",
        recommendation="Escape filter characters with ldap.filter.escape_filter_chars() / ldap_escape() before searching.",
    ),
    Rule(
        id="INJ006", title="XPath injection via dynamic expression", severity="high", cwe="CWE-643",
        languages=ANY,
        pattern=r"""\.(?:xpath|find|findall|evaluate)\s*\(\s*(?:f["'][^"']*//|["'][^"']*//[^"']*["']\s*(?:\+|%|\.format\s*\()|`[^`]*//[^`]*\$\{)""",
        message="Building an XPath query by concatenating strings allows attackers to extract arbitrary XML nodes.",
        recommendation="Use parameterised XPath variables or strictly validate input against an allow-list.",
    ),
    Rule(
        id="INJ007", title="Server-Side Template Injection (SSTI) via dynamic template", severity="critical",
        cwe="CWE-1336", languages=PY + JS + PHP + RUBY,
        pattern=(r"""\bjinja2\.Template\s*\(.*(?:\+|%|\.format\s*\(|\bf["']|request\.)"""
                 r"""|\b(?:ejs|pug|nunjucks|handlebars)\.(?:render|compile|renderString)\s*\(.*\breq\."""
                 r"""|\bERB\.new\s*\(.*\bparams\b|->createTemplate\s*\(.*\$_(?:GET|POST|REQUEST)"""),
        message="Compiling user-controlled text as a template frequently leads to remote code execution.",
        recommendation="Load static template files from disk and pass untrusted data strictly as template context variables.",
    ),
    Rule(
        id="INJ008", title="Sensitive credential or secret written to logs", severity="medium", cwe="CWE-532",
        languages=ANY,
        pattern=(r"""(?i)\b(?:logger|logging)\.(?:debug|info|warning|error|critical|exception)\s*\([^)]*\b(?:password|passwd|secret|api_key|access_token|private_key|credit_card|ssn)\b"""
                 r"""|\bconsole\.log\s*\([^)]*\b(?:password|passwd|secret|apiKey|accessToken|privateKey)\b"""),
        exclude=r"""(?i)(?:redacted|masked|\*\*\*|invalid password|missing|required|expired|length|hash)""",
        message="Logging secrets, passwords, or tokens exposes sensitive credentials in log aggregators and files.",
        recommendation="Redact or omit credentials and PII before logging.",
    ),
    Rule(
        id="INJ009", title="ReDoS: catastrophic regex or regex compiled from user input", severity="medium",
        cwe="CWE-1333", languages=PY + JS + PHP + JAVA + GO + RUBY + C + SHELL,
        pattern=(r"""\(\s*(?:[^()]*[+*][^()]*)\)\s*[+*]"""
                 r"""|\b(?:new\s+RegExp|re\.(?:compile|match|search|findall))\s*\(\s*(?:request\.|req\.(?:query|body|params)|\$_(?:GET|POST))"""),
        message="Nested quantifiers or attacker-supplied regular expressions can cause exponential backtracking (Denial of Service).",
        recommendation="Simplify overlapping quantifiers, use re.escape() for literal user search terms, or enforce timeouts/RE2.",
    ),
    Rule(
        id="INJ010", title="Email header injection via untrusted input", severity="medium", cwe="CWE-93",
        languages=PHP + PY,
        pattern=(r"""\bmail\s*\([^)]*\$_(?:GET|POST|REQUEST)"""
                 r"""|\b(?:msg|email)\[\s*["'](?:To|From|Subject|Cc|Bcc)["']\s*\]\s*=\s*request\."""),
        message="Unvalidated newlines in email headers allow attackers to inject BCC recipients or hijack messages for spam.",
        recommendation="Reject CR/LF characters in email header values and validate addresses with a strict parser.",
    ),
    Rule(
        id="INJ011", title="CSV / spreadsheet formula injection risk", severity="low", cwe="CWE-1236",
        languages=PY + PHP,
        pattern=r"""\b(?:writerow|fputcsv)\s*\(.*(?:\brequest\.|\$_(?:GET|POST|REQUEST))""",
        message="Writing unsanitized user values starting with =, +, -, or @ into CSV files can execute formulas in Excel/Sheets.",
        recommendation="Prefix cells starting with =, +, -, @, tab, or CR with a leading single quote (') or sanitize inputs.",
    ),
    Rule(
        id="INJ012", title="Unsafe SQLite/DB LIKE wildcard or ORDER BY interpolation", severity="medium",
        cwe="CWE-89", languages=ANY,
        pattern=r"""(?i)\bORDER\s+BY\s+["']?\s*(?:\+|%s|\{|\$\{|\.\s*\$)""",
        message="Interpolating column names or sort directions into ORDER BY allows blind SQL injection.",
        recommendation="Map user sort keys through a fixed dictionary/allow-list of permitted column names.",
    ),
    Rule(
        id="INJ013", title="Rust secret written to logs", severity="medium", cwe="CWE-532", languages=RUST,
        pattern=r"""\b(?:trace|debug|info|warn|error|e?println)!\s*\(.*(?:\{(?:\w+\.)?(?:password|passwd|secret|api_key|access_token|private_key)(?::[^}]*)?\}|",\s*(?:[^()]*,\s*)?&?(?:\w+\.)*(?:password|passwd|secret|api_key|access_token|private_key)\s*[,)])""",
        exclude=r"""(?i)redacted|masked|\*\*\*""",
        message="Secrets written to logs are exposed to anyone who can read them.",
        recommendation="Omit or redact secrets before logging.",
    ),
    Rule(
        id="INJ014", title="Rust LDAP filter built with format!", severity="high", cwe="CWE-90", languages=RUST,
        pattern=r"""(?i)\bformat!\s*\(\s*"\(+[&|!]?\(?(?:uid|cn|sAMAccountName|mail|memberOf)=[^"]*\{""",
        exclude=r"""ldap_escape""",
        message="Unescaped input in an LDAP filter can change the query.",
        recommendation="Escape values with ldap3::ldap_escape().",
    ),
]


def check(code: CodeInput) -> list[Finding]:
    return run_rules(code, RULES)
